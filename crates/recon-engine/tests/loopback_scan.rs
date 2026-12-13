//! Tests d'intégration du moteur, contre de vrais sockets TCP.
//!
//! Tout se déroule sur `127.0.0.1`, pour trois raisons : les tests restent
//! déterministes, ils n'émettent rien vers l'extérieur, et ils s'exécutent en
//! intégration continue sans accès réseau.
//!
//! # Ce que ces tests ne couvrent pas
//!
//! L'état `Filtered` suppose qu'un équipement rejette les paquets sans
//! répondre. Le reproduire exigerait un filtre réseau, donc des privilèges que
//! le moteur se refuse précisément à demander. Cette traduction est vérifiée
//! au niveau de la classification des erreurs système, dans les tests
//! unitaires du module `tcp`, et devra être confirmée sur le laboratoire
//! Proxmox, face à un pare-feu réel.
//!
//! De même, la borne de concurrence n'est pas observable de l'extérieur : le
//! noyau achève la poignée de main même lorsque le serveur n'accepte pas
//! encore la connexion. Elle repose sur `buffer_unordered`, et la valeur
//! retenue est validée à la construction du plan.

// Fichier de test d'intégration : compilé comme une crate à part, sans
// `cfg(test)`. L'exemption posée dans `lib.rs` ne s'y applique donc pas, et
// doit être répétée ici. Dans un test, une panique *est* le rapport d'échec.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::Ipv4Addr;
use std::time::Duration;

use recon_core::{AuthorizedScope, Reachability, ScopePolicy};
use recon_engine::{EngineEvent, EngineLimits, ScanOutcome, ScanPlan, ScanRequest, run_scan};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Politique autorisant la boucle locale, et elle seule.
fn loopback_policy() -> ScopePolicy {
    ScopePolicy::new(
        vec![AuthorizedScope::new(
            "127.0.0.0/8".parse().expect("CIDR de boucle locale valide"),
            Some("tests".into()),
        )],
        1024,
    )
}

fn plan(ports: &str) -> ScanPlan {
    ScanPlan::authorize(
        &loopback_policy(),
        EngineLimits::default(),
        ScanRequest {
            target: "127.0.0.1/32".parse().expect("cible valide"),
            ports: ports.parse().expect("ports valides"),
            concurrency: 16,
            connect_timeout: Duration::from_millis(500),
            connection_attempts_per_second: None,
            read_banners: false,
            banner_timeout_ms: 200,
            resolve_hostnames: false,
            dns_timeout_ms: 200,
            read_mac_addresses: false,
            inspect_tls: false,
        },
    )
    .expect("la boucle locale est autorisée")
}

/// Exécute un scan et renvoie tous les événements émis.
async fn collect(plan: ScanPlan, cancel: CancellationToken) -> (ScanOutcome, Vec<EngineEvent>) {
    let (sender, mut receiver) = mpsc::channel(1024);
    let task = tokio::spawn(async move { run_scan(plan, sender, cancel).await });
    let mut events = Vec::new();
    while let Some(event) = receiver.recv().await {
        events.push(event);
    }
    (task.await.expect("la tâche de scan ne panique pas"), events)
}

/// Ouvre un port d'écoute et renvoie son numéro. L'écouteur doit rester vivant.
async fn listening_port() -> (TcpListener, u16) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("liaison sur un port libre");
    let port = listener.local_addr().expect("adresse locale").port();
    (listener, port)
}

/// Réserve un port puis le libère : plus rien n'y écoute.
async fn free_port() -> u16 {
    let (listener, port) = listening_port().await;
    drop(listener);
    port
}

#[tokio::test]
async fn an_open_port_is_detected() {
    let (_listener, port) = listening_port().await;
    let (outcome, events) = collect(plan(&port.to_string()), CancellationToken::new()).await;

    assert_eq!(outcome, ScanOutcome::Completed);
    let opened: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            EngineEvent::PortOpen { port, .. } => Some(*port),
            _ => None,
        })
        .collect();
    assert_eq!(opened, vec![port]);
}

#[tokio::test]
async fn a_port_with_no_listener_is_reported_closed() {
    let port = free_port().await;
    let (outcome, events) = collect(plan(&port.to_string()), CancellationToken::new()).await;

    assert_eq!(outcome, ScanOutcome::Completed);
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, EngineEvent::PortOpen { .. })),
        "aucun port ne devait être ouvert"
    );
    let tally = events
        .iter()
        .find_map(|e| match e {
            EngineEvent::HostObserved { tally, .. } => Some(*tally),
            _ => None,
        })
        .expect("un bilan de machine doit être émis");
    assert_eq!(tally.open, 0);
    // Là où le système renvoie un RST, le port est fermé. Sous Windows, le
    // mode furtif absorbe souvent ce refus : la sonde expire et le port est
    // filtré. Les deux signaux restent distincts d'un port ouvert.
    assert_eq!(
        tally.closed + tally.filtered,
        1,
        "le port sans écouteur doit être fermé ou filtré"
    );
    if !cfg!(windows) {
        assert_eq!(tally.closed, 1, "un refus explicite était attendu");
    }
}

/// Un refus explicite prouve que la machine est là : elle doit être rapportée
/// comme répondante, et non comme éteinte.
#[tokio::test]
async fn a_host_refusing_every_port_is_still_reported_responsive() {
    let a = free_port().await;
    let b = free_port().await;
    let (_, events) = collect(plan(&format!("{a},{b}")), CancellationToken::new()).await;

    let reachability = events
        .iter()
        .find_map(|e| match e {
            EngineEvent::HostObserved { reachability, .. } => Some(*reachability),
            _ => None,
        })
        .expect("un bilan de machine doit être émis");
    assert_eq!(reachability, Reachability::Responsive);
}

#[tokio::test]
async fn open_and_closed_ports_are_distinguished_in_the_same_scan() {
    let (_listener, open) = listening_port().await;
    let closed = free_port().await;
    let (_, events) = collect(plan(&format!("{open},{closed}")), CancellationToken::new()).await;

    let tally = events
        .iter()
        .find_map(|e| match e {
            EngineEvent::HostObserved { tally, .. } => Some(*tally),
            _ => None,
        })
        .expect("un bilan de machine doit être émis");
    assert_eq!(tally.open, 1);
    assert_eq!(tally.closed + tally.filtered, 1);
    if !cfg!(windows) {
        assert_eq!(tally.closed, 1);
    }
    assert_eq!(tally.total(), 2);
}

#[tokio::test]
async fn the_scan_announces_its_size_before_probing() {
    let (_listener, port) = listening_port().await;
    let (_, events) = collect(plan(&port.to_string()), CancellationToken::new()).await;

    match events.first().expect("au moins un événement") {
        EngineEvent::Started {
            addresses,
            ports,
            probes,
        } => {
            assert_eq!(*addresses, 1);
            assert_eq!(*ports, 1);
            assert_eq!(*probes, 1);
        }
        other => panic!("le premier événement doit annoncer le scan, obtenu {other:?}"),
    }
}

#[tokio::test]
async fn progress_reaches_the_announced_total() {
    let ports: Vec<String> = {
        let mut v = Vec::new();
        for _ in 0..20 {
            v.push(free_port().await.to_string());
        }
        v
    };
    let (outcome, events) = collect(plan(&ports.join(",")), CancellationToken::new()).await;

    assert_eq!(outcome, ScanOutcome::Completed);
    let last = events
        .iter()
        .filter_map(|e| match e {
            EngineEvent::Progress { done, total } => Some((*done, *total)),
            _ => None,
        })
        .next_back()
        .expect("au moins un événement de progression");
    assert_eq!(last.0, last.1, "la progression doit atteindre son total");
}

#[tokio::test]
async fn the_last_event_is_always_the_outcome() {
    let (_listener, port) = listening_port().await;
    let (_, events) = collect(plan(&port.to_string()), CancellationToken::new()).await;

    assert!(
        matches!(
            events.last(),
            Some(EngineEvent::Finished {
                outcome: ScanOutcome::Completed
            })
        ),
        "obtenu {:?}",
        events.last()
    );
}

/// L'annulation doit interrompre le scan sans détruire ce qui a déjà été
/// observé, et l'issue doit le refléter.
#[tokio::test]
async fn cancellation_stops_the_scan_and_reports_it() {
    let cancel = CancellationToken::new();
    cancel.cancel();

    let ports: Vec<String> = {
        let mut v = Vec::new();
        for _ in 0..50 {
            v.push(free_port().await.to_string());
        }
        v
    };
    let (outcome, events) = collect(plan(&ports.join(",")), cancel).await;

    assert_eq!(outcome, ScanOutcome::Cancelled);
    assert!(
        matches!(
            events.last(),
            Some(EngineEvent::Finished {
                outcome: ScanOutcome::Cancelled
            })
        ),
        "obtenu {:?}",
        events.last()
    );
}

/// Une cible hors périmètre ne doit pas pouvoir produire de plan, donc pas de
/// scan. C'est la barrière qui rend l'oubli de vérification impossible.
#[test]
fn an_unauthorized_target_yields_no_plan() {
    let refused = ScanPlan::authorize(
        &loopback_policy(),
        EngineLimits::default(),
        ScanRequest {
            target: "192.168.1.0/24".parse().expect("cible valide"),
            ports: "80".parse().expect("ports valides"),
            concurrency: 16,
            connect_timeout: Duration::from_millis(500),
            connection_attempts_per_second: None,
            read_banners: false,
            banner_timeout_ms: 200,
            resolve_hostnames: false,
            dns_timeout_ms: 200,
            read_mac_addresses: false,
            inspect_tls: false,
        },
    );
    assert!(
        refused.is_err(),
        "la cible hors périmètre doit être refusée"
    );
}

// ---------------------------------------------------------------------------
// IPv6
// ---------------------------------------------------------------------------
//
// Ces tests restent déterministes sur une machine dépourvue de pile IPv6 :
// ils portent sur l'autorisation et la planification, pas sur le réseau. Le
// comportement réel d'un scan IPv6 doit être confirmé sur le laboratoire.

/// Politique autorisant un bloc IPv6 de documentation.
fn ipv6_policy() -> ScopePolicy {
    ScopePolicy::new(
        vec![AuthorizedScope::new(
            "2001:db8::/32".parse().expect("CIDR IPv6 valide"),
            Some("documentation".into()),
        )],
        1024,
    )
}

fn request(target: &str, ports: &str) -> ScanRequest {
    ScanRequest {
        target: target.parse().expect("cible valide"),
        ports: ports.parse().expect("ports valides"),
        concurrency: 8,
        connect_timeout: Duration::from_millis(200),
        connection_attempts_per_second: None,
        read_banners: false,
        banner_timeout_ms: 200,
        resolve_hostnames: false,
        dns_timeout_ms: 200,
        read_mac_addresses: false,
        inspect_tls: false,
    }
}

#[test]
fn an_authorized_ipv6_target_yields_a_plan() {
    let plan = ScanPlan::authorize(
        &ipv6_policy(),
        EngineLimits::default(),
        request("2001:db8::/126", "22,80"),
    )
    .expect("le bloc est autorisé");
    assert_eq!(plan.probes(), 8, "4 adresses x 2 ports");
    assert!(plan.target().is_ipv6());
}

/// Un périmètre IPv6 ne doit jamais autoriser une cible IPv4, ni l'inverse.
#[test]
fn a_scope_of_one_family_never_authorizes_the_other() {
    assert!(
        ScanPlan::authorize(
            &ipv6_policy(),
            EngineLimits::default(),
            request("127.0.0.1/32", "80")
        )
        .is_err(),
        "un périmètre IPv6 ne doit pas autoriser une cible IPv4"
    );
    assert!(
        ScanPlan::authorize(
            &loopback_policy(),
            EngineLimits::default(),
            request("2001:db8::1/128", "80")
        )
        .is_err(),
        "un périmètre IPv4 ne doit pas autoriser une cible IPv6"
    );
}

/// Un bloc IPv6 de taille usuelle dépasse de très loin les plafonds : il doit
/// être refusé sans que le calcul du nombre de sondes ne déborde.
#[test]
fn a_large_ipv6_block_is_refused_without_overflowing() {
    let error = ScanPlan::authorize(
        &ipv6_policy(),
        EngineLimits::default(),
        request("2001:db8::/32", "80"),
    )
    .expect_err("un /32 IPv6 couvre 2^96 adresses");
    assert!(
        matches!(error, recon_engine::PlanError::Scope(_)),
        "obtenu {error:?}"
    );
}

// ---------------------------------------------------------------------------
// Identification de services
// ---------------------------------------------------------------------------

/// Ouvre un port qui annonce une bannière, comme le ferait un vrai service.
async fn banner_listener(banner: &'static [u8]) -> (tokio::task::JoinHandle<()>, u16) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("liaison sur un port libre");
    let port = listener.local_addr().expect("adresse locale").port();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            use tokio::io::AsyncWriteExt;
            let _ = stream.write_all(banner).await;
            let _ = stream.flush().await;
            // Laisse le temps au client de lire avant la fermeture.
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    (task, port)
}

fn plan_with_banners(ports: &str) -> ScanPlan {
    ScanPlan::authorize(
        &loopback_policy(),
        EngineLimits::default(),
        ScanRequest {
            target: "127.0.0.1/32".parse().expect("cible valide"),
            ports: ports.parse().expect("ports valides"),
            concurrency: 8,
            connect_timeout: Duration::from_millis(500),
            connection_attempts_per_second: None,
            read_banners: true,
            banner_timeout_ms: 500,
            resolve_hostnames: false,
            dns_timeout_ms: 200,
            read_mac_addresses: false,
            inspect_tls: false,
        },
    )
    .expect("la boucle locale est autorisée")
}

/// Preuve que l'identification est réelle : un service qui s'annonce est
/// identifié, et le résultat porte la marque d'une observation.
#[tokio::test]
async fn a_service_announcing_itself_is_actually_identified() {
    let (task, port) = banner_listener(b"SSH-2.0-OpenSSH_9.2p1 Debian-2\r\n").await;
    let (_, events) = collect(
        plan_with_banners(&port.to_string()),
        CancellationToken::new(),
    )
    .await;
    task.abort();

    let services = events
        .iter()
        .find_map(|event| match event {
            EngineEvent::PortOpen { services, .. } => Some(services.clone()),
            _ => None,
        })
        .expect("un port ouvert devait être signalé");

    let observed = services
        .iter()
        .find(|evidence| evidence.source == recon_core::ServiceSource::Banner)
        .expect("la bannière devait être lue");
    assert_eq!(observed.name, "ssh");
    assert_eq!(observed.product.as_deref(), Some("OpenSSH"));
    assert_eq!(observed.version.as_deref(), Some("9.2p1"));
    assert_eq!(
        observed.confidence(),
        recon_core::ServiceConfidence::Observed
    );
}

/// Un service muet ne doit produire aucune observation : seule subsiste la
/// déduction d'après le numéro de port, marquée comme telle.
#[tokio::test]
async fn a_silent_service_yields_only_an_assumption() {
    // Le port 22 est dans la table des services usuels, mais cet écouteur ne
    // dit rien — comme le ferait un serveur HTTP, qui attend le client.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let (_, events) = collect(
        plan_with_banners(&port.to_string()),
        CancellationToken::new(),
    )
    .await;
    let services = events
        .iter()
        .find_map(|event| match event {
            EngineEvent::PortOpen { services, .. } => Some(services.clone()),
            _ => None,
        })
        .expect("un port ouvert devait être signalé");

    assert!(
        services
            .iter()
            .all(|evidence| evidence.source != recon_core::ServiceSource::Banner),
        "aucune bannière n'a été émise : rien ne doit être rapporté comme observé"
    );
}

/// La lecture est passive : le service ne doit recevoir aucun octet.
#[tokio::test]
async fn nothing_is_ever_sent_to_the_probed_service() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = std::sync::Arc::clone(&received);

    let task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let _ = stream.write_all(b"SSH-2.0-OpenSSH_9.2p1\r\n").await;
            let mut buffer = [0_u8; 64];
            // Lit ce que le client envoie, le cas échéant.
            if let Ok(Ok(count)) =
                tokio::time::timeout(Duration::from_millis(300), stream.read(&mut buffer)).await
            {
                counter.fetch_add(count, std::sync::atomic::Ordering::SeqCst);
            }
        }
    });

    let (_, _events) = collect(
        plan_with_banners(&port.to_string()),
        CancellationToken::new(),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    task.abort();

    assert_eq!(
        received.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "ReconForge ne doit émettre aucune charge utile vers le service sondé"
    );
}
