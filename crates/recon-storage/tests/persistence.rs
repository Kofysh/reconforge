//! Tests d'intégration de la persistance, sur de vraies bases SQLite.
//!
//! Les bases en mémoire sont utilisées quand la durabilité n'est pas en jeu,
//! et une base sur fichier quand il faut vérifier qu'une donnée survit à la
//! fermeture du processus.

// Fichier de test d'intégration : compilé comme une crate à part, sans
// `cfg(test)`. Dans un test, une panique *est* le rapport d'échec.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use recon_core::{AuthorizedScope, PortState, Reachability, ScanState, ScopePolicy};
use recon_engine::{EngineLimits, ScanOutcome, ScanPlan, ScanRequest, run_scan};
use recon_storage::assets::{self, ObservationCounts};
use recon_storage::scans::{self, NewScan};
use recon_storage::stats;
use recon_storage::{Database, persist_scan};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn new_scan(public_id: &str) -> NewScan {
    NewScan {
        public_id: public_id.to_owned(),
        scope_id: None,
        target_cidr: "127.0.0.1/32".to_owned(),
        port_spec: "80".to_owned(),
        concurrency: 16,
        connect_timeout_ms: 500,
        rate_limit_cps: None,
        probes_total: 1,
    }
}

// --------------------------------------------------------------------------
// Réglages de la base
// --------------------------------------------------------------------------

/// Les réglages de concurrence et d'intégrité doivent être vérifiables, et
/// non seulement déclarés.
#[tokio::test]
async fn the_connection_settings_are_actually_applied() {
    let db = Database::open_in_memory().await.unwrap();

    assert_eq!(db.journal_mode().await.unwrap().to_lowercase(), "memory");
    assert!(
        db.foreign_keys_enabled().await.unwrap(),
        "les clés étrangères sont désactivées par défaut dans SQLite : \
         sans ce réglage, les contraintes du schéma ne s'appliquent pas"
    );
    assert_eq!(db.busy_timeout_ms().await.unwrap(), 5_000);
}

/// Une base sur fichier doit bien être en WAL : c'est ce qui permet à l'API
/// de servir des lectures pendant qu'un scan écrit.
#[tokio::test]
async fn a_file_database_uses_write_ahead_logging() {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::open(&dir.path().join("reconforge.db"))
        .await
        .unwrap();
    assert_eq!(db.journal_mode().await.unwrap().to_lowercase(), "wal");
}

/// Vérifie que les contraintes sont réellement appliquées, et pas seulement
/// déclarées dans le schéma. C'est tout l'enjeu de `PRAGMA foreign_keys` :
/// sans lui, SQLite accepte silencieusement une référence vers une ligne
/// inexistante.
#[tokio::test]
async fn foreign_keys_are_enforced() {
    let db = Database::open_in_memory().await.unwrap();
    let pool = db.pool();

    // On obtient un identifiant valide, puis on supprime le scan : la
    // référence devient pendante.
    let scan_id = scans::create(pool, &new_scan("ephemere")).await.unwrap();
    sqlx::query("DELETE FROM scans WHERE public_id = 'ephemere'")
        .execute(pool)
        .await
        .unwrap();

    let mut tx = pool.begin().await.unwrap();
    let asset_id = assets::upsert(
        &mut tx,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        "10.0.0.0/8",
    )
    .await
    .unwrap();
    let refused = assets::record_port(&mut tx, asset_id, scan_id, 80, PortState::Open, None).await;
    assert!(
        refused.is_err(),
        "une référence vers un scan supprimé doit être refusée"
    );
}

/// La suppression d'un scan doit emporter ses observations : sans cascade
/// effective, la base accumulerait des lignes orphelines.
#[tokio::test]
async fn deleting_a_scan_cascades_to_its_observations() {
    let db = Database::open_in_memory().await.unwrap();
    let pool = db.pool();

    let scan_id = scans::create(pool, &new_scan("a-supprimer")).await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    let asset_id = assets::upsert(
        &mut tx,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        "10.0.0.0/8",
    )
    .await
    .unwrap();
    assets::record_port(&mut tx, asset_id, scan_id, 80, PortState::Open, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(assets::ports_for(pool, asset_id).await.unwrap().len(), 1);

    sqlx::query("DELETE FROM scans WHERE public_id = 'a-supprimer'")
        .execute(pool)
        .await
        .unwrap();
    assert!(
        assets::ports_for(pool, asset_id).await.unwrap().is_empty(),
        "les observations du scan supprimé doivent disparaître"
    );
}

// --------------------------------------------------------------------------
// Cycle de vie d'un scan
// --------------------------------------------------------------------------

#[tokio::test]
async fn a_scan_moves_through_its_states() {
    let db = Database::open_in_memory().await.unwrap();
    let pool = db.pool();

    let id = scans::create(pool, &new_scan("scan-1")).await.unwrap();
    let record = scans::find_by_public_id(pool, "scan-1").await.unwrap();
    assert_eq!(record.state, ScanState::Pending);
    assert!(record.started_at.is_none());

    scans::mark_running(pool, id).await.unwrap();
    let record = scans::find_by_public_id(pool, "scan-1").await.unwrap();
    assert_eq!(record.state, ScanState::Running);
    assert!(record.started_at.is_some());

    scans::mark_finished(pool, id, ScanState::Completed, None, None)
        .await
        .unwrap();
    let record = scans::find_by_public_id(pool, "scan-1").await.unwrap();
    assert_eq!(record.state, ScanState::Completed);
    assert!(record.finished_at.is_some());
}

#[tokio::test]
async fn an_unknown_scan_is_reported_as_missing() {
    let db = Database::open_in_memory().await.unwrap();
    assert!(
        scans::find_by_public_id(db.pool(), "inexistant")
            .await
            .is_err()
    );
}

#[tokio::test]
async fn recent_scans_use_the_requested_page() {
    let db = Database::open_in_memory().await.unwrap();
    let pool = db.pool();
    for public_id in ["scan-a", "scan-b", "scan-c"] {
        scans::create(pool, &new_scan(public_id)).await.unwrap();
    }

    let first = scans::list_recent(pool, 1, 0).await.unwrap();
    let second = scans::list_recent(pool, 1, 1).await.unwrap();
    let third = scans::list_recent(pool, 1, 2).await.unwrap();
    assert_eq!(first[0].public_id, "scan-c");
    assert_eq!(second[0].public_id, "scan-b");
    assert_eq!(third[0].public_id, "scan-a");
    assert!(scans::list_recent(pool, 1, 3).await.unwrap().is_empty());
}

/// Un scan resté « en cours » après un arrêt du serveur n'est porté par
/// aucune tâche : le laisser ainsi afficherait une activité inexistante.
#[tokio::test]
async fn interrupted_scans_are_closed_at_startup() {
    let db = Database::open_in_memory().await.unwrap();
    let pool = db.pool();

    let running = scans::create(pool, &new_scan("en-cours")).await.unwrap();
    scans::mark_running(pool, running).await.unwrap();
    let done = scans::create(pool, &new_scan("termine")).await.unwrap();
    scans::mark_finished(pool, done, ScanState::Completed, None, None)
        .await
        .unwrap();

    let repaired = scans::recover_interrupted(pool).await.unwrap();
    assert_eq!(repaired, 1, "seul le scan en cours devait être corrigé");

    let record = scans::find_by_public_id(pool, "en-cours").await.unwrap();
    assert_eq!(record.state, ScanState::Failed);
    assert_eq!(record.error_kind.as_deref(), Some("interrupted"));

    let untouched = scans::find_by_public_id(pool, "termine").await.unwrap();
    assert_eq!(untouched.state, ScanState::Completed);
}

// --------------------------------------------------------------------------
// Historisation
// --------------------------------------------------------------------------

/// Exigence centrale du schéma : un second scan ajoute à l'historique, il ne
/// remplace pas les observations précédentes.
#[tokio::test]
async fn a_second_scan_adds_to_history_instead_of_overwriting_it() {
    let db = Database::open_in_memory().await.unwrap();
    let pool = db.pool();
    let address = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));

    let mut asset_id = None;
    for public_id in ["scan-a", "scan-b"] {
        let scan_id = scans::create(pool, &new_scan(public_id)).await.unwrap();
        let mut tx = pool.begin().await.unwrap();
        let id = assets::upsert(&mut tx, address, "10.0.0.0/8")
            .await
            .unwrap();
        assets::record_observation(
            &mut tx,
            id,
            scan_id,
            "10.0.0.0/8",
            Reachability::Responsive,
            ObservationCounts {
                open: 1,
                ..ObservationCounts::default()
            },
        )
        .await
        .unwrap();
        assets::record_port(&mut tx, id, scan_id, 22, PortState::Open, Some(1_200))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        asset_id = Some(id);
    }

    let asset_id = asset_id.unwrap();
    assert_eq!(
        assets::count(pool).await.unwrap(),
        1,
        "la même adresse ne doit pas créer un second actif"
    );
    assert_eq!(
        assets::observation_count(pool, asset_id).await.unwrap(),
        2,
        "les deux observations doivent coexister"
    );
    assert_eq!(
        assets::ports_for(pool, asset_id).await.unwrap().len(),
        2,
        "les deux observations de port doivent coexister"
    );
}

/// Les avis catalogués sont liés au bilan qui les a réellement produits.
/// Une autre version ou un autre jeu de ports ne doit pas conserver un avis
/// obsolète comme s'il venait du dernier scan.
#[tokio::test]
async fn cve_matches_follow_the_latest_host_scan_without_losing_history() {
    let db = Database::open_in_memory().await.unwrap();
    let pool = db.pool();
    let address = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 30));
    let mut asset_id = None;

    for (number, version) in [Some("1.0"), None, Some("2.0")].into_iter().enumerate() {
        let scan_id = scans::create(pool, &new_scan(&format!("cve-{number}")))
            .await
            .unwrap();
        let mut tx = pool.begin().await.unwrap();
        let id = assets::upsert(&mut tx, address, "10.0.0.0/8")
            .await
            .unwrap();
        assets::record_observation(
            &mut tx,
            id,
            scan_id,
            "10.0.0.0/8",
            Reachability::Responsive,
            ObservationCounts {
                open: 1,
                ..ObservationCounts::default()
            },
        )
        .await
        .unwrap();
        if let Some(version) = version {
            assets::record_cve(
                &mut tx,
                id,
                scan_id,
                "ExampleServer",
                version,
                "CVE-2099-0001",
                "high",
                "Avis de test",
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
        asset_id = Some(id);

        let listed = assets::list(pool, 10, 0).await.unwrap();
        let current = &listed[0].cves;
        match version {
            Some(version) => {
                assert_eq!(current.len(), 1);
                assert_eq!(current[0].version, version);
            }
            None => assert!(
                current.is_empty(),
                "un ancien avis ne doit pas rester actuel"
            ),
        }
    }

    let stored: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM cve_observations WHERE asset_id = ?")
            .bind(asset_id.unwrap().get())
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(stored, 2, "les deux correspondances restent historisées");
}

/// La pagination de l'export porte sur les machines visibles. Un actif masqué
/// placé au début de l'ordre ne doit pas consommer une place dans la limite.
#[tokio::test]
async fn visible_assets_are_filtered_before_limit_and_offset() {
    let db = Database::open_in_memory().await.unwrap();
    let pool = db.pool();
    let scan_id = scans::create(pool, &new_scan("visibilite")).await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    for (last, open) in [(1_u8, 0_i64), (2, 1), (3, 1)] {
        let id = assets::upsert(
            &mut tx,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, last)),
            "10.0.0.0/8",
        )
        .await
        .unwrap();
        assets::record_observation(
            &mut tx,
            id,
            scan_id,
            "10.0.0.0/8",
            Reachability::Responsive,
            ObservationCounts {
                open,
                ..ObservationCounts::default()
            },
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();

    assert_eq!(
        assets::list(pool, 1, 0).await.unwrap()[0].ip_text,
        "10.0.0.1"
    );
    assert_eq!(
        assets::list_visible(pool, 1, 0).await.unwrap()[0].ip_text,
        "10.0.0.2"
    );
    assert_eq!(
        assets::list_visible(pool, 1, 1).await.unwrap()[0].ip_text,
        "10.0.0.3"
    );
    assert!(assets::list_visible(pool, 1, 2).await.unwrap().is_empty());
}

#[tokio::test]
async fn a_certificate_is_attached_to_the_port_from_its_own_scan() {
    let db = Database::open_in_memory().await.unwrap();
    let pool = db.pool();
    let first = scans::create(pool, &new_scan("tls-a")).await.unwrap();
    let second = scans::create(pool, &new_scan("tls-b")).await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    let asset_id = assets::upsert(
        &mut tx,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 31)),
        "10.0.0.0/8",
    )
    .await
    .unwrap();
    let first_port = assets::record_port(&mut tx, asset_id, first, 443, PortState::Open, None)
        .await
        .unwrap();
    let second_port = assets::record_port(&mut tx, asset_id, second, 443, PortState::Open, None)
        .await
        .unwrap();
    assert_ne!(first_port, second_port);
    let selected = assets::latest_port_observation(&mut tx, asset_id, first, 443)
        .await
        .unwrap();
    assert_eq!(selected, Some(first_port));
    assets::record_certificate(
        &mut tx,
        selected.unwrap(),
        "certificat du premier scan",
        "CA",
        "2026-01-01",
        "2027-01-01",
        "",
        false,
        false,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let attached_scan: i64 = sqlx::query_scalar(
        "SELECT p.scan_id FROM certificate_observations c \
         JOIN port_observations p ON p.id = c.port_observation_id \
         WHERE c.subject = 'certificat du premier scan'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(attached_scan, first.get());
}

#[tokio::test]
async fn assets_are_sorted_numerically_not_lexicographically() {
    let db = Database::open_in_memory().await.unwrap();
    let pool = db.pool();
    let mut tx = pool.begin().await.unwrap();
    for last in [10_u8, 9, 100, 2] {
        assets::upsert(
            &mut tx,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, last)),
            "192.168.1.0/24",
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();

    let listed: Vec<String> = assets::list(pool, 10, 0)
        .await
        .unwrap()
        .into_iter()
        .map(|a| a.ip_text)
        .collect();
    assert_eq!(
        listed,
        vec![
            "192.168.1.2",
            "192.168.1.9",
            "192.168.1.10",
            "192.168.1.100"
        ],
        "un tri sur le texte placerait .10 avant .9"
    );
}

// --------------------------------------------------------------------------
// Chaîne complète moteur → persistance
// --------------------------------------------------------------------------

fn loopback_policy() -> ScopePolicy {
    ScopePolicy::new(
        vec![AuthorizedScope::new("127.0.0.0/8".parse().unwrap(), None)],
        1024,
    )
}

async fn scan_loopback_port(db: &Database, public_id: &str, port: u16) {
    let pool = db.pool();
    let scan_id = scans::create(
        pool,
        &NewScan {
            port_spec: port.to_string(),
            ..new_scan(public_id)
        },
    )
    .await
    .unwrap();
    let plan = ScanPlan::authorize(
        &loopback_policy(),
        EngineLimits::default(),
        ScanRequest {
            target: "127.0.0.1/32".parse().unwrap(),
            ports: port.to_string().parse().unwrap(),
            concurrency: 1,
            connect_timeout: Duration::from_millis(250),
            connection_attempts_per_second: None,
            read_banners: false,
            banner_timeout_ms: 200,
            resolve_hostnames: false,
            dns_timeout_ms: 200,
            read_mac_addresses: false,
            inspect_tls: false,
        },
    )
    .unwrap();
    let (sender, receiver) = mpsc::channel(16);
    let engine = tokio::spawn(run_scan(plan, sender, CancellationToken::new()));
    assert_eq!(
        persist_scan(db, scan_id, "127.0.0.0/8", receiver)
            .await
            .unwrap(),
        ScanOutcome::Completed
    );
    assert_eq!(engine.await.unwrap(), ScanOutcome::Completed);
}

#[tokio::test]
async fn a_real_scan_is_persisted_end_to_end() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let open_port = listener.local_addr().unwrap().port();

    let db = Database::open_in_memory().await.unwrap();
    let pool = db.pool();
    let scan_id = scans::create(pool, &new_scan("scan-reel")).await.unwrap();

    let plan = ScanPlan::authorize(
        &loopback_policy(),
        EngineLimits::default(),
        ScanRequest {
            target: "127.0.0.1/32".parse().unwrap(),
            ports: open_port.to_string().parse().unwrap(),
            concurrency: 8,
            connect_timeout: Duration::from_millis(500),
            connection_attempts_per_second: None,
            read_banners: true,
            banner_timeout_ms: 200,
            resolve_hostnames: false,
            dns_timeout_ms: 200,
            read_mac_addresses: false,
            inspect_tls: false,
        },
    )
    .unwrap();

    let (sender, receiver) = mpsc::channel(256);
    let engine = tokio::spawn(run_scan(plan, sender, CancellationToken::new()));
    persist_scan(&db, scan_id, "127.0.0.0/8", receiver)
        .await
        .unwrap();
    engine.await.unwrap();

    let record = scans::find_by_public_id(pool, "scan-reel").await.unwrap();
    assert_eq!(record.state, ScanState::Completed);
    assert!(record.started_at.is_some());
    assert!(record.finished_at.is_some());

    let listed = assets::list(pool, 10, 0).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].ip_text, "127.0.0.1");
    assert_eq!(
        listed[0].open_ports, 1,
        "le port ouvert doit être inventorié"
    );

    let ports = assets::ports_for(pool, listed[0].id).await.unwrap();
    assert_eq!(ports.len(), 1);
    assert_eq!(ports[0].port, i64::from(open_port));
    assert_eq!(ports[0].state, PortState::Open);
    assert!(ports[0].latency_us.is_some());
}

/// Un bilan de machine est écrit même si aucun port ouvert n'est émis par le
/// moteur. Le deuxième scan traverse vraiment la pile TCP et l'écrivain.
#[tokio::test]
async fn a_real_rescan_after_service_closure_hides_the_asset() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let db = Database::open_in_memory().await.unwrap();
    let pool = db.pool();

    scan_loopback_port(&db, "service-ouvert", port).await;
    let asset = &assets::list(pool, 10, 0).await.unwrap()[0];
    assert_eq!(asset.open_ports, 1);
    assert_eq!(stats::overview(pool).await.unwrap().open_ports, 1);
    assert_eq!(
        stats::top_open_ports(pool, 10).await.unwrap(),
        vec![(i64::from(port), 1)]
    );

    drop(listener);
    scan_loopback_port(&db, "service-ferme", port).await;

    let listed = assets::list(pool, 10, 0).await.unwrap();
    assert_eq!(listed.len(), 1, "l'historique brut reste consultable");
    assert_eq!(
        listed[0].open_ports, 0,
        "l'inventaire visible masquera l'actif"
    );
    assert_eq!(stats::overview(pool).await.unwrap().open_ports, 0);
    assert!(stats::top_open_ports(pool, 10).await.unwrap().is_empty());
    let history = assets::ports_for(pool, listed[0].id).await.unwrap();
    assert_eq!(
        history.len(),
        1,
        "l'ancien port ouvert reste dans l'historique"
    );
    assert_eq!(history[0].state, PortState::Open);
}

/// Le bilan visible porte sur les ports choisis pour le dernier scan, même si
/// un autre port ouvert n'a pas été resondé. Garder le même jeu de ports est
/// donc nécessaire pour comparer deux inventaires visibles.
#[tokio::test]
async fn a_scan_of_another_port_replaces_the_visible_open_count() {
    let active = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let open_port = active.local_addr().unwrap().port();
    let temporary = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let other_port = temporary.local_addr().unwrap().port();
    drop(temporary);

    let db = Database::open_in_memory().await.unwrap();
    scan_loopback_port(&db, "premier-port", open_port).await;
    assert_eq!(
        assets::list(db.pool(), 10, 0).await.unwrap()[0].open_ports,
        1
    );

    scan_loopback_port(&db, "autre-port", other_port).await;
    assert_eq!(
        assets::list(db.pool(), 10, 0).await.unwrap()[0].open_ports,
        0
    );
    assert_eq!(stats::overview(db.pool()).await.unwrap().open_ports, 0);
    assert!(
        stats::top_open_ports(db.pool(), 10)
            .await
            .unwrap()
            .is_empty()
    );
    drop(active);
}

/// Les résultats doivent survivre à la fermeture complète de la base, ce qui
/// est la seule façon de vérifier la persistance réelle.
#[tokio::test]
async fn results_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("reconforge.db");
    let address = IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3));

    {
        let db = Database::open(&path).await.unwrap();
        let pool = db.pool();
        let scan_id = scans::create(pool, &new_scan("avant-redemarrage"))
            .await
            .unwrap();
        let mut tx = pool.begin().await.unwrap();
        let asset_id = assets::upsert(&mut tx, address, "10.0.0.0/8")
            .await
            .unwrap();
        assets::record_port(&mut tx, asset_id, scan_id, 443, PortState::Open, Some(900))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        scans::mark_finished(pool, scan_id, ScanState::Completed, None, None)
            .await
            .unwrap();
        db.close().await;
    }

    let db = Database::open(&path).await.unwrap();
    let pool = db.pool();
    let record = scans::find_by_public_id(pool, "avant-redemarrage")
        .await
        .unwrap();
    assert_eq!(record.state, ScanState::Completed);

    let listed = assets::list(pool, 10, 0).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].ip_text, "10.1.2.3");
    assert_eq!(listed[0].open_ports, 1);
}

#[tokio::test]
async fn a_closed_port_updates_legacy_assets_without_a_host_bilan() {
    let db = Database::open_in_memory().await.unwrap();
    let pool = db.pool();
    let address = IpAddr::V4(Ipv4Addr::new(10, 1, 2, 4));

    let first = scans::create(pool, &new_scan("port-ouvert")).await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    let asset = assets::upsert(&mut tx, address, "10.0.0.0/8")
        .await
        .unwrap();
    assets::record_port(&mut tx, asset, first, 443, PortState::Open, Some(100))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(assets::list(pool, 10, 0).await.unwrap()[0].open_ports, 1);

    let second = scans::create(pool, &new_scan("port-ferme")).await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    assets::record_port(&mut tx, asset, second, 443, PortState::Closed, Some(100))
        .await
        .unwrap();
    tx.commit().await.unwrap();

    assert_eq!(assets::list(pool, 10, 0).await.unwrap()[0].open_ports, 0);
    assert_eq!(stats::overview(pool).await.unwrap().open_ports, 0);
    assert!(stats::top_open_ports(pool, 10).await.unwrap().is_empty());
}

/// Une annulation ne doit pas détruire ce qui a déjà été découvert.
#[tokio::test]
async fn a_cancelled_scan_keeps_what_it_found() {
    let db = Database::open_in_memory().await.unwrap();
    let pool = db.pool();
    let scan_id = scans::create(pool, &new_scan("scan-annule")).await.unwrap();

    let cancel = CancellationToken::new();
    cancel.cancel();

    let plan = ScanPlan::authorize(
        &loopback_policy(),
        EngineLimits::default(),
        ScanRequest {
            target: "127.0.0.1/32".parse().unwrap(),
            ports: "1-100".parse().unwrap(),
            concurrency: 8,
            connect_timeout: Duration::from_millis(200),
            connection_attempts_per_second: None,
            read_banners: true,
            banner_timeout_ms: 200,
            resolve_hostnames: false,
            dns_timeout_ms: 200,
            read_mac_addresses: false,
            inspect_tls: false,
        },
    )
    .unwrap();

    let (sender, receiver) = mpsc::channel(256);
    let engine = tokio::spawn(run_scan(plan, sender, cancel));
    persist_scan(&db, scan_id, "127.0.0.0/8", receiver)
        .await
        .unwrap();
    engine.await.unwrap();

    let record = scans::find_by_public_id(pool, "scan-annule").await.unwrap();
    assert_eq!(record.state, ScanState::Cancelled);
}

// ---------------------------------------------------------------------------
// IPv6
// ---------------------------------------------------------------------------

/// Les deux familles cohabitent dans le même inventaire, et l'ordre reste
/// utile : l'IPv4 d'abord, puis l'IPv6, chacune triée numériquement.
#[tokio::test]
async fn both_address_families_coexist_and_sort_sensibly() {
    let db = Database::open_in_memory().await.unwrap();
    let pool = db.pool();
    let mut tx = pool.begin().await.unwrap();
    for text in [
        "2001:db8::10",
        "192.168.1.10",
        "2001:db8::9",
        "192.168.1.9",
        "::1",
    ] {
        let address: IpAddr = text.parse().unwrap();
        assets::upsert(&mut tx, address, "test").await.unwrap();
    }
    tx.commit().await.unwrap();

    let listed: Vec<String> = assets::list(pool, 10, 0)
        .await
        .unwrap()
        .into_iter()
        .map(|asset| asset.ip_text)
        .collect();
    assert_eq!(
        listed,
        vec![
            "192.168.1.9",
            "192.168.1.10",
            "::1",
            "2001:db8::9",
            "2001:db8::10"
        ],
        "l'IPv4 doit précéder l'IPv6, et chaque famille être triée numériquement"
    );
}

/// Une adresse IPv6 doit pouvoir porter des observations comme une IPv4.
#[tokio::test]
async fn an_ipv6_asset_carries_observations() {
    let db = Database::open_in_memory().await.unwrap();
    let pool = db.pool();
    let scan_id = scans::create(pool, &new_scan("scan-v6")).await.unwrap();
    let address: IpAddr = "2001:db8::1".parse().unwrap();

    let mut tx = pool.begin().await.unwrap();
    let asset_id = assets::upsert(&mut tx, address, "2001:db8::/32")
        .await
        .unwrap();
    assets::record_observation(
        &mut tx,
        asset_id,
        scan_id,
        "2001:db8::/32",
        Reachability::Responsive,
        ObservationCounts {
            open: 1,
            ..ObservationCounts::default()
        },
    )
    .await
    .unwrap();
    assets::record_port(&mut tx, asset_id, scan_id, 443, PortState::Open, Some(500))
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let listed = assets::list(pool, 10, 0).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].ip_text, "2001:db8::1");
    assert_eq!(listed[0].open_ports, 1);
}

/// Deux adresses de familles différentes ne doivent jamais être confondues,
/// même si leurs représentations entières coïncidaient.
#[tokio::test]
async fn the_two_families_are_never_confused() {
    let db = Database::open_in_memory().await.unwrap();
    let pool = db.pool();
    let mut tx = pool.begin().await.unwrap();
    let v4 = assets::upsert(&mut tx, "0.0.0.1".parse().unwrap(), "test")
        .await
        .unwrap();
    let v6 = assets::upsert(&mut tx, "::1".parse().unwrap(), "test")
        .await
        .unwrap();
    tx.commit().await.unwrap();

    assert_ne!(v4.get(), v6.get(), "deux actifs distincts étaient attendus");
    assert_eq!(assets::count(pool).await.unwrap(), 2);
}

// ---------------------------------------------------------------------------
// Comparaison de scans
// ---------------------------------------------------------------------------

use recon_core::ServiceEvidence;
use recon_storage::comparison;
use recon_storage::scans::ScanId;

/// Un port ouvert et le service éventuellement observé dessus.
type PortWithService<'a> = (u16, Option<&'a str>);

/// Une machine et ses ports ouverts.
type HostWithPorts<'a> = (&'a str, &'a [PortWithService<'a>]);

/// Enregistre un scan complet : un actif, ses ports ouverts, et le service
/// éventuellement observé sur chacun.
async fn record_scan(db: &Database, public_id: &str, hosts: &[HostWithPorts<'_>]) -> ScanId {
    let pool = db.pool();
    let scan_id = scans::create(pool, &new_scan(public_id)).await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    for (address, ports) in hosts {
        let address: IpAddr = address.parse().unwrap();
        let asset_id = assets::upsert(&mut tx, address, "test").await.unwrap();
        assets::record_observation(
            &mut tx,
            asset_id,
            scan_id,
            "test",
            Reachability::Responsive,
            ObservationCounts {
                open: ports.len() as i64,
                ..ObservationCounts::default()
            },
        )
        .await
        .unwrap();
        for (port, service) in *ports {
            let observation = assets::record_port(
                &mut tx,
                asset_id,
                scan_id,
                *port,
                PortState::Open,
                Some(100),
            )
            .await
            .unwrap();
            if let Some(name) = service {
                assets::record_service(
                    &mut tx,
                    observation,
                    &ServiceEvidence {
                        source: recon_core::ServiceSource::Banner,
                        name: (*name).to_owned(),
                        product: None,
                        version: None,
                        raw_excerpt: None,
                    },
                )
                .await
                .unwrap();
            }
        }
    }
    tx.commit().await.unwrap();
    scans::mark_finished(pool, scan_id, ScanState::Completed, None, None)
        .await
        .unwrap();
    scan_id
}

#[tokio::test]
async fn comparing_a_scan_with_itself_reports_no_change() {
    let db = Database::open_in_memory().await.unwrap();
    let scan = record_scan(&db, "identique", &[("10.0.0.1", &[(22, Some("ssh"))])]).await;

    let diff = comparison::compare(db.pool(), scan, scan).await.unwrap();
    assert!(diff.is_unchanged(), "obtenu {diff:?}");
    assert_eq!(diff.total_changes(), 0);
}

#[tokio::test]
async fn a_new_host_is_reported_as_new() {
    let db = Database::open_in_memory().await.unwrap();
    let before = record_scan(&db, "avant", &[("10.0.0.1", &[(22, None)])]).await;
    let after = record_scan(
        &db,
        "apres",
        &[("10.0.0.1", &[(22, None)]), ("10.0.0.2", &[(80, None)])],
    )
    .await;

    let diff = comparison::compare(db.pool(), before, after).await.unwrap();
    assert_eq!(diff.new_assets.len(), 1);
    assert_eq!(diff.new_assets[0].address, "10.0.0.2");
    assert!(diff.unseen_assets.is_empty());
}

/// Un actif absent du scan courant n'a pas « disparu » : il n'a pas été revu.
/// Le vocabulaire doit refléter cette prudence.
#[tokio::test]
async fn a_host_no_longer_seen_is_reported_as_unseen() {
    let db = Database::open_in_memory().await.unwrap();
    let before = record_scan(
        &db,
        "avant-2",
        &[("10.0.0.1", &[(22, None)]), ("10.0.0.9", &[(80, None)])],
    )
    .await;
    let after = record_scan(&db, "apres-2", &[("10.0.0.1", &[(22, None)])]).await;

    let diff = comparison::compare(db.pool(), before, after).await.unwrap();
    assert_eq!(diff.unseen_assets.len(), 1);
    assert_eq!(diff.unseen_assets[0].address, "10.0.0.9");
    assert!(diff.new_assets.is_empty());
}

#[tokio::test]
async fn ports_opening_and_closing_are_both_reported() {
    let db = Database::open_in_memory().await.unwrap();
    let before = record_scan(
        &db,
        "ports-avant",
        &[("10.0.0.1", &[(22, None), (80, None)])],
    )
    .await;
    let after = record_scan(
        &db,
        "ports-apres",
        &[("10.0.0.1", &[(22, None), (443, None)])],
    )
    .await;

    let diff = comparison::compare(db.pool(), before, after).await.unwrap();
    assert_eq!(diff.opened_ports.len(), 1);
    assert_eq!(diff.opened_ports[0].port, 443);
    assert_eq!(diff.closed_ports.len(), 1);
    assert_eq!(diff.closed_ports[0].port, 80);
}

/// Un changement de version d'un service exposé est précisément ce qu'un audit
/// cherche à détecter.
#[tokio::test]
async fn a_service_change_on_the_same_port_is_detected() {
    let db = Database::open_in_memory().await.unwrap();
    let before = record_scan(&db, "svc-avant", &[("10.0.0.1", &[(22, Some("ssh"))])]).await;
    let after = record_scan(&db, "svc-apres", &[("10.0.0.1", &[(22, Some("telnet"))])]).await;

    let diff = comparison::compare(db.pool(), before, after).await.unwrap();
    assert_eq!(diff.service_changes.len(), 1);
    let change = &diff.service_changes[0];
    assert_eq!(change.port, 22);
    assert_eq!(change.before.as_deref(), Some("ssh"));
    assert_eq!(change.after.as_deref(), Some("telnet"));
}

/// Un service identique ne doit pas être signalé comme ayant changé.
#[tokio::test]
async fn an_unchanged_service_is_not_reported() {
    let db = Database::open_in_memory().await.unwrap();
    let before = record_scan(&db, "svc-stable-1", &[("10.0.0.1", &[(22, Some("ssh"))])]).await;
    let after = record_scan(&db, "svc-stable-2", &[("10.0.0.1", &[(22, Some("ssh"))])]).await;

    let diff = comparison::compare(db.pool(), before, after).await.unwrap();
    assert!(diff.service_changes.is_empty(), "obtenu {diff:?}");
}

/// Les déductions d'après le numéro de port ne doivent jamais apparaître comme
/// un changement : la table des services usuels ne varie pas d'un scan à
/// l'autre.
#[tokio::test]
async fn port_guesses_never_appear_as_service_changes() {
    let db = Database::open_in_memory().await.unwrap();
    let pool = db.pool();
    let mut ids = Vec::new();
    for public_id in ["guess-1", "guess-2"] {
        let scan_id = scans::create(pool, &new_scan(public_id)).await.unwrap();
        let mut tx = pool.begin().await.unwrap();
        let asset_id = assets::upsert(&mut tx, "10.0.0.1".parse().unwrap(), "test")
            .await
            .unwrap();
        let observation =
            assets::record_port(&mut tx, asset_id, scan_id, 22, PortState::Open, Some(1))
                .await
                .unwrap();
        assets::record_service(
            &mut tx,
            observation,
            &ServiceEvidence::from_port(22).unwrap(),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        ids.push(scan_id);
    }

    let diff = comparison::compare(pool, ids[0], ids[1]).await.unwrap();
    assert!(
        diff.service_changes.is_empty(),
        "une déduction n'est pas une observation : {diff:?}"
    );
}
