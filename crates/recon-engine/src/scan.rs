//! Exécution d'un scan autorisé.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use futures::StreamExt;
use recon_core::PortState;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::dns::ReverseResolver;
use crate::event::{EngineEvent, PortTally, ScanOutcome};
use crate::plan::ScanPlan;
use crate::rate_limit::RateLimiter;
use crate::tcp::{ProbeOutcome, ServiceProbe, probe_port};

/// Résolutions DNS menées de front.
///
/// Volontairement modeste : un serveur DNS de laboratoire supporte mal des
/// centaines de requêtes simultanées, et la résolution n'est pas le but du
/// scan.
const DNS_CONCURRENCY: usize = 16;

/// Négociations TLS menées de front.
///
/// Plus coûteuses qu'une simple connexion : chacune mobilise de la
/// cryptographie et plusieurs échanges.
const TLS_CONCURRENCY: usize = 8;

/// Avancement d'une machine dont toutes les sondes ne sont pas terminées.
#[derive(Debug, Default)]
struct HostProgress {
    /// Sondes tentées, échecs locaux compris.
    attempts: u32,
    /// Décompte des seules sondes ayant produit une observation.
    tally: PortTally,
}

/// Exécute un scan et publie ses observations sur `events`.
///
/// # Concurrence
///
/// Les sondes sont produites par un flux paresseux consommé par
/// `buffer_unordered`. Ce choix n'est pas cosmétique : contrairement à un
/// `JoinSet` que l'on alimenterait en boucle, `buffer_unordered` exerce une
/// contre-pression naturelle, en ne créant une sonde que lorsqu'une place se
/// libère. Un `/24` sur cent ports représente 25 600 sondes ; les créer toutes
/// avant que la première n'aboutisse saturerait la mémoire et les descripteurs
/// de fichiers.
///
/// Les adresses sont parcourues l'une après l'autre, tous ports confondus.
/// Cet ordre concentre la charge sur une machine à la fois, mais il permet de
/// publier son bilan dès qu'elle est terminée, et borne le nombre de machines
/// suivies simultanément en mémoire.
///
/// # Annulation
///
/// À la première sonde annulée, le scan s'arrête. Les observations déjà
/// publiées restent valides : une annulation ne détruit pas ce qui a été
/// découvert.
pub async fn run_scan(
    plan: ScanPlan,
    events: mpsc::Sender<EngineEvent>,
    cancel: CancellationToken,
) -> ScanOutcome {
    macro_rules! emit {
        ($event:expr) => {
            if events.send($event).await.is_err() {
                tracing::debug!("consommateur d'événements disparu, arrêt du scan");
                return ScanOutcome::ConsumerGone;
            }
        };
    }

    // Saturation à la frontière : le plan compte en u128 pour pouvoir refuser
    // un bloc IPv6 sans déborder, mais ce qui est réellement exécuté tient
    // toujours dans un u64.
    let total_probes = u64::try_from(plan.probes()).unwrap_or(u64::MAX);
    let ports: Arc<Vec<u16>> = Arc::new(plan.ports().ports().collect());
    let ports_per_host = u32::try_from(ports.len()).unwrap_or(u32::MAX);
    let connect_timeout = plan.connect_timeout();
    let plan_inspects_tls = plan.inspect_tls();
    let service_probe = ServiceProbe {
        read_banners: plan.read_banners(),
        banner_timeout: plan.banner_timeout(),
    };
    let limiter = plan
        .connection_attempts_per_second()
        .map(|rate| Arc::new(RateLimiter::new(rate)));

    tracing::info!(
        target = %plan.target(),
        probes = total_probes,
        concurrency = plan.concurrency(),
        "démarrage du scan"
    );

    emit!(EngineEvent::Started {
        addresses: u64::try_from(plan.target().address_count()).unwrap_or(u64::MAX),
        ports: ports_per_host,
        probes: total_probes,
    });

    let pairs = futures::stream::iter(plan.target().addresses()).flat_map(move |address| {
        let ports = Arc::clone(&ports);
        futures::stream::iter((0..ports.len()).map(move |index| (address, ports[index])))
    });

    let mut probes = pairs
        .map(|(address, port)| {
            let cancel = cancel.clone();
            let limiter = limiter.clone();
            async move {
                if let Some(limiter) = &limiter {
                    limiter.acquire().await;
                }
                let outcome =
                    probe_port(address, port, connect_timeout, service_probe, &cancel).await;
                (address, port, outcome)
            }
        })
        .buffer_unordered(plan.concurrency());

    // Palier de progression : un centième du travail, au moins une sonde.
    // Émettre un événement par sonde noierait le navigateur sur un /24.
    let progress_step = (total_probes / 100).max(1);
    let mut hosts: HashMap<IpAddr, HostProgress> = HashMap::new();
    // Machines ayant effectivement répondu : les seules dont il vaille la
    // peine de chercher le nom.
    let mut responsive: Vec<IpAddr> = Vec::new();
    // Ports ouverts sur lesquels une négociation TLS a des chances d'aboutir.
    let mut tls_candidates: Vec<(IpAddr, u16)> = Vec::new();
    let mut done: u64 = 0;
    let mut cancelled = false;

    while let Some((address, port, outcome)) = probes.next().await {
        done += 1;

        if matches!(outcome, ProbeOutcome::Cancelled) {
            cancelled = true;
            break;
        }

        // Mise à jour de l'état d'abord, sans point d'attente : le bilan d'une
        // machine ne peut pas être emprunté de part et d'autre d'un `.await`.
        let completed = {
            let entry = hosts.entry(address).or_default();
            entry.attempts += 1;
            if let ProbeOutcome::Observed { state, .. } = &outcome {
                match state {
                    PortState::Open => entry.tally.open += 1,
                    PortState::Closed => entry.tally.closed += 1,
                    PortState::Filtered => entry.tally.filtered += 1,
                    PortState::Unreachable => entry.tally.unreachable += 1,
                }
            }
            (entry.attempts >= ports_per_host).then_some(entry.tally)
        };
        if completed.is_some() {
            hosts.remove(&address);
        }

        // Publication ensuite.
        match outcome {
            ProbeOutcome::LocalFailure { reason } => {
                tracing::warn!(%address, port, %reason, "sonde impossible");
                emit!(EngineEvent::ProbeFailed {
                    address,
                    port,
                    reason,
                });
            }
            ProbeOutcome::Observed {
                state: PortState::Open,
                latency,
                services,
            } => {
                if plan_inspects_tls && recon_core::is_likely_tls(port) {
                    tls_candidates.push((address, port));
                }
                emit!(EngineEvent::PortOpen {
                    address,
                    port,
                    latency,
                    services,
                });
            }
            // Les ports fermés, filtrés ou injoignables sont comptabilisés
            // dans le bilan de la machine, sans événement individuel.
            ProbeOutcome::Observed { .. } | ProbeOutcome::Cancelled => {}
        }

        if let Some(tally) = completed {
            let reachability = tally.reachability();
            if reachability == recon_core::Reachability::Responsive {
                responsive.push(address);
            }
            emit!(EngineEvent::HostObserved {
                address,
                reachability,
                tally,
            });
        }

        if done.is_multiple_of(progress_step) {
            emit!(EngineEvent::Progress {
                done,
                total: total_probes,
            });
        }
    }

    // Inspection TLS, après les sondes et seulement sur les ports ouverts qui
    // s'y prêtent. C'est la seule étape du moteur qui émet quoi que ce soit :
    // une négociation TLS exige que le client parle en premier.
    if !cancelled && plan.inspect_tls() && !tls_candidates.is_empty() {
        let timeout = plan.connect_timeout();
        let mut inspections = futures::stream::iter(tls_candidates)
            .map(|(address, port)| async move {
                (
                    address,
                    port,
                    crate::tls::inspect(address, port, timeout).await,
                )
            })
            .buffer_unordered(TLS_CONCURRENCY);
        while let Some((address, port, certificate)) = inspections.next().await {
            if let Some(certificate) = certificate {
                emit!(EngineEvent::CertificateObserved {
                    address,
                    port,
                    certificate,
                });
            }
        }
    }

    // Cache de voisinage : lu une seule fois, après les sondes. Le noyau l'a
    // rempli en contactant les machines ; aucun paquet n'est émis ici.
    if !cancelled && plan.read_mac_addresses() && !responsive.is_empty() {
        let cache = crate::neighbour::read_cache();
        for address in &responsive {
            if let Some(mac) = cache.get(address) {
                emit!(EngineEvent::MacResolved {
                    address: *address,
                    mac: mac.clone(),
                });
            }
        }
    }

    // Résolution inverse, après les sondes et seulement pour les machines
    // ayant répondu. Menée en parallèle : une requête DNS lente ne doit pas
    // allonger le scan, et l'absence de nom est un résultat acceptable.
    if !cancelled
        && plan.resolve_hostnames()
        && !responsive.is_empty()
        && let Some(resolver) = ReverseResolver::from_system(plan.dns_timeout())
    {
        let mut lookups = futures::stream::iter(responsive.clone())
            .map(|address| {
                let resolver = resolver.clone();
                async move { (address, resolver.lookup(address).await) }
            })
            .buffer_unordered(DNS_CONCURRENCY);
        while let Some((address, hostname)) = lookups.next().await {
            if let Some(hostname) = hostname {
                emit!(EngineEvent::HostnameResolved { address, hostname });
            }
        }
    }

    let outcome = if cancelled {
        ScanOutcome::Cancelled
    } else {
        ScanOutcome::Completed
    };

    // Dernier palier, pour que la progression affichée atteigne bien son
    // total lorsque le scan s'est déroulé jusqu'au bout.
    if !cancelled && !done.is_multiple_of(progress_step) {
        emit!(EngineEvent::Progress {
            done,
            total: total_probes,
        });
    }

    tracing::info!(?outcome, done, total = total_probes, "scan terminé");
    emit!(EngineEvent::Finished { outcome });
    outcome
}
