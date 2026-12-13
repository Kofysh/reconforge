//! Écrivain unique : draine le flux du moteur et persiste ses observations.
//!
//! C'est ici que se résout la contrainte centrale de SQLite : **un seul
//! écrivain à la fois**. Le moteur produit depuis des centaines de tâches
//! concurrentes, mais toutes passent par un canal, et cette tâche est la seule
//! à écrire. La base ne voit jamais qu'un flux ordonné, et jamais de
//! `SQLITE_BUSY`.

use std::collections::HashMap;
use std::net::IpAddr;

use recon_core::{PortState, Reachability, ServiceEvidence};
use recon_engine::{EngineEvent, ScanOutcome};
use tokio::sync::mpsc::Receiver;

use crate::assets::{self, ObservationCounts};
use crate::db::Database;
use crate::error::StorageError;
use crate::scans::{self, ScanId};

/// Un port ouvert en attente d'écriture, avec ce qui a été établi sur son
/// service.
#[derive(Debug, Clone)]
struct PendingPort {
    port: u16,
    latency_us: i64,
    services: Vec<ServiceEvidence>,
}

/// Consomme les événements d'un scan et les persiste.
///
/// # Lots
///
/// Les ports ouverts sont accumulés par machine et écrits en une transaction
/// unique au moment où la machine est terminée. Ce découpage n'est pas
/// arbitraire : `HostObserved` est le moment où l'on dispose à la fois du
/// bilan et de tous les ports de cette machine, donc le plus petit lot
/// cohérent.
///
/// # Erreurs
///
/// Échoue si une écriture échoue. Le scan est alors laissé dans l'état où il
/// se trouvait, et l'appelant décide de la suite.
pub async fn persist_scan(
    db: &Database,
    scan_id: ScanId,
    subnet: &str,
    mut events: Receiver<EngineEvent>,
) -> Result<ScanOutcome, StorageError> {
    let pool = db.pool();
    let mut pending: HashMap<IpAddr, Vec<PendingPort>> = HashMap::new();
    let mut seq: i64 = 0;
    let mut outcome = ScanOutcome::ConsumerGone;

    while let Some(event) = events.recv().await {
        match event {
            EngineEvent::Started {
                addresses, probes, ..
            } => {
                scans::mark_running(pool, scan_id).await?;
                seq += 1;
                scans::append_event(
                    pool,
                    scan_id,
                    seq,
                    "info",
                    "started",
                    &format!("scan démarré : {addresses} adresses, {probes} sondes"),
                )
                .await?;
            }

            EngineEvent::PortOpen {
                address,
                port,
                latency,
                services,
            } => {
                pending.entry(address).or_default().push(PendingPort {
                    port,
                    latency_us: i64::try_from(latency.as_micros()).unwrap_or(i64::MAX),
                    services,
                });
            }

            // Un échec local n'est pas une observation : il est journalisé,
            // jamais enregistré comme un état de port.
            EngineEvent::ProbeFailed {
                address,
                port,
                reason,
            } => {
                seq += 1;
                scans::append_event(
                    pool,
                    scan_id,
                    seq,
                    "warn",
                    "probe_failed",
                    &format!("sonde impossible sur {address}:{port} — {reason}"),
                )
                .await?;
            }

            EngineEvent::HostObserved {
                address,
                reachability,
                tally,
                icmp,
            } => {
                let ports = pending.remove(&address).unwrap_or_default();
                let mut tx = pool.begin().await?;

                let asset_id = assets::upsert(&mut tx, address, subnet).await?;
                assets::record_observation(
                    &mut tx,
                    asset_id,
                    scan_id,
                    subnet,
                    reachability,
                    ObservationCounts {
                        open: i64::from(tally.open),
                        closed: i64::from(tally.closed),
                        filtered: i64::from(tally.filtered),
                        unreachable: i64::from(tally.unreachable),
                    },
                )
                .await?;
                if let Some(icmp) = icmp {
                    assets::set_icmp(&mut tx, asset_id, icmp.as_str()).await?;
                }
                for port in &ports {
                    let observation_id = assets::record_port(
                        &mut tx,
                        asset_id,
                        scan_id,
                        port.port,
                        PortState::Open,
                        Some(port.latency_us),
                    )
                    .await?;
                    for evidence in &port.services {
                        assets::record_service(&mut tx, observation_id, evidence).await?;
                    }
                }

                tx.commit().await?;
            }

            EngineEvent::HostnameResolved { address, hostname } => {
                let mut tx = pool.begin().await?;
                let asset_id = assets::upsert(&mut tx, address, subnet).await?;
                assets::set_hostname(&mut tx, asset_id, &hostname).await?;
                tx.commit().await?;
            }

            // Les certificats arrivent après les bilans de machine : ils sont
            // donc rattachés par une mise à jour, le port existant déjà.
            EngineEvent::CertificateObserved {
                address,
                port,
                certificate,
            } => {
                let names = certificate.subject_alt_names.join(",");
                let mut tx = pool.begin().await?;
                let asset_id = assets::upsert(&mut tx, address, subnet).await?;
                let observation =
                    assets::latest_port_observation(&mut tx, asset_id, scan_id, port).await?;
                if let Some(observation) = observation {
                    assets::record_certificate(
                        &mut tx,
                        observation,
                        &certificate.subject,
                        &certificate.issuer,
                        &certificate.not_before,
                        &certificate.not_after,
                        &names,
                        certificate.self_signed,
                        certificate.expired,
                    )
                    .await?;
                }
                tx.commit().await?;
            }

            EngineEvent::OsIdentified {
                address,
                family,
                detail,
            } => {
                let mut tx = pool.begin().await?;
                let asset_id = assets::upsert(&mut tx, address, subnet).await?;
                assets::set_os(&mut tx, asset_id, &family, &detail).await?;
                tx.commit().await?;
            }

            EngineEvent::CveMatched {
                address,
                cve_id,
                severity,
                summary,
                product,
                version,
            } => {
                let mut tx = pool.begin().await?;
                let asset_id = assets::upsert(&mut tx, address, subnet).await?;
                assets::record_cve(
                    &mut tx, asset_id, scan_id, &product, &version, &cve_id, &severity, &summary,
                )
                .await?;
                tx.commit().await?;
            }

            EngineEvent::MacResolved { address, mac } => {
                let mut tx = pool.begin().await?;
                let asset_id = assets::upsert(&mut tx, address, subnet).await?;
                assets::set_mac(&mut tx, asset_id, &mac).await?;
                tx.commit().await?;
            }

            EngineEvent::Progress { done, .. } => {
                scans::set_progress(pool, scan_id, i64::try_from(done).unwrap_or(i64::MAX)).await?;
            }

            EngineEvent::Finished { outcome: finished } => {
                outcome = finished;
            }
        }
    }

    // Des machines peuvent rester en attente si le scan a été annulé en cours
    // de route : leurs ports déjà découverts sont conservés, car une
    // annulation ne doit pas détruire ce qui a été observé.
    flush_remaining(db, scan_id, subnet, pending).await?;
    finalize(db, scan_id, outcome, seq).await?;
    Ok(outcome)
}

/// Écrit les ports des machines dont le bilan n'est jamais arrivé.
async fn flush_remaining(
    db: &Database,
    scan_id: ScanId,
    subnet: &str,
    pending: HashMap<IpAddr, Vec<PendingPort>>,
) -> Result<(), StorageError> {
    if pending.is_empty() {
        return Ok(());
    }
    let mut tx = db.pool().begin().await?;
    for (address, ports) in pending {
        let asset_id = assets::upsert(&mut tx, address, subnet).await?;
        // Le bilan reste partiel, mais ses ports ouverts ont bien été vus.
        // Sans cette ligne, un ancien bilan masquerait la découverte faite
        // avant l'annulation.
        assets::record_observation(
            &mut tx,
            asset_id,
            scan_id,
            subnet,
            Reachability::Responsive,
            ObservationCounts {
                open: i64::try_from(ports.len()).unwrap_or(i64::MAX),
                ..ObservationCounts::default()
            },
        )
        .await?;
        for port in ports {
            let observation_id = assets::record_port(
                &mut tx,
                asset_id,
                scan_id,
                port.port,
                PortState::Open,
                Some(port.latency_us),
            )
            .await?;
            for evidence in &port.services {
                assets::record_service(&mut tx, observation_id, evidence).await?;
            }
        }
    }
    tx.commit().await?;
    Ok(())
}

/// Consigne l'issue du scan.
async fn finalize(
    db: &Database,
    scan_id: ScanId,
    outcome: ScanOutcome,
    seq: i64,
) -> Result<(), StorageError> {
    let pool = db.pool();
    let (state, kind, message) = match outcome {
        ScanOutcome::Completed => (recon_core::ScanState::Completed, None, None),
        ScanOutcome::Cancelled => (recon_core::ScanState::Cancelled, None, None),
        ScanOutcome::ConsumerGone => (
            recon_core::ScanState::Failed,
            Some("consumer_gone"),
            Some("le flux d'événements s'est interrompu avant la fin du scan"),
        ),
    };
    scans::mark_finished(pool, scan_id, state, kind, message).await?;
    scans::append_event(
        pool,
        scan_id,
        seq + 1,
        if kind.is_some() { "error" } else { "info" },
        "finished",
        &format!("scan terminé : {}", state.as_str()),
    )
    .await?;
    Ok(())
}
