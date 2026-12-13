//! Exécution d'un scan autorisé.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use futures::StreamExt;
use recon_core::{IcmpState, OsHint, PortState, Reachability, ServiceSource};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::dns::ReverseResolver;
use crate::event::{EngineEvent, PortTally, ScanOutcome};
use crate::plan::ScanPlan;
use crate::rate_limit::RateLimiter;
use crate::tcp::{ProbeOutcome, ServiceProbe, probe_port};

/// Sondes ICMP menées de front, après les ports, pour les machines muettes.
const ICMP_CONCURRENCY: usize = 32;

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

    let mut os_hints: HashMap<IpAddr, OsHint> = HashMap::new();
    let mut cve_matches: HashMap<IpAddr, Vec<NotedCve>> = HashMap::new();
    let mut deferred: Vec<(IpAddr, PortTally)> = Vec::new();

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
                note_identity(&services, &mut os_hints, &mut cve_matches, address);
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
            // Les machines muettes en TCP sont sondées en ICMP ensuite : leur
            // bilan attend cette réponse, pour ne pas les publier deux fois.
            if tally.reachability() == Reachability::Unresponsive {
                deferred.push((address, tally));
            } else {
                if tally.reachability() == Reachability::Responsive {
                    responsive.push(address);
                }
                for event in host_events(
                    address,
                    tally.reachability(),
                    tally,
                    None,
                    os_hints.get(&address),
                    cve_matches.get(&address).map(Vec::as_slice).unwrap_or(&[]),
                ) {
                    emit!(event);
                }
            }
        }

        if done.is_multiple_of(progress_step) {
            emit!(EngineEvent::Progress {
                done,
                total: total_probes,
            });
        }
    }

    // Inspection TLS, après les sondes et seulement sur les ports ouverts qui
    // s'y prêtent. Une négociation TLS exige que le client parle en premier ;
    // elle reste désactivée par défaut. L'ICMP, plus bas, n'est émis que pour
    // les machines que le TCP n'a pas prouvées.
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

    // ICMP seulement pour les machines dont aucun port n'a répondu. Une
    // réponse les fait passer à `responsive` ; un silence reste un silence.
    if !cancelled && !deferred.is_empty() {
        let timeout = plan.connect_timeout();
        let mut echoes = futures::stream::iter(deferred)
            .map(|(address, tally)| async move {
                let icmp = crate::icmp::echo(address, timeout).await;
                (address, tally, icmp)
            })
            .buffer_unordered(ICMP_CONCURRENCY);
        while let Some((address, tally, icmp)) = echoes.next().await {
            let reachability = if icmp == IcmpState::Reply {
                responsive.push(address);
                Reachability::Responsive
            } else {
                tally.reachability()
            };
            for event in host_events(address, reachability, tally, Some(icmp), None, &[]) {
                emit!(event);
            }
        }
    }

    // Adresses MAC. Le cache Linux a été rempli par le noyau en contactant
    // les machines. Sur Windows, `SendARP` interroge le segment local pour
    // celles que le cache ne connaît pas. Au-delà d'un routeur, rien n'est
    // inventé.
    if !cancelled && plan.read_mac_addresses() && !responsive.is_empty() {
        let cache = crate::neighbour::read_cache();
        for address in &responsive {
            if let Some(mac) = crate::neighbour::mac_for(*address, &cache) {
                emit!(EngineEvent::MacResolved {
                    address: *address,
                    mac,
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

/// Retient le système et les avis lus dans les bannières d'une machine.
///
/// Seules les preuves observées comptent. Une déduction d'après le port n'a
/// ni texte de distribution fiable, ni version à rapprocher d'un avis.
/// Avis retenu pour une machine, avec le logiciel qui l'a déclenché.
struct NotedCve {
    id: &'static str,
    severity: &'static str,
    summary: &'static str,
    product: String,
    version: String,
}

fn note_identity(
    services: &[recon_core::ServiceEvidence],
    os_hints: &mut HashMap<IpAddr, OsHint>,
    cve_matches: &mut HashMap<IpAddr, Vec<NotedCve>>,
    address: IpAddr,
) {
    for evidence in services {
        if evidence.source == ServiceSource::PortGuess {
            continue;
        }
        let observed = evidence
            .raw_excerpt
            .as_deref()
            .and_then(recon_core::hint_from_text)
            .or_else(|| {
                evidence
                    .product
                    .as_deref()
                    .and_then(recon_core::hint_from_text)
            });
        if let Some(hint) = observed {
            os_hints.entry(address).or_insert(hint);
        }
        if let (Some(product), Some(version)) = (&evidence.product, &evidence.version) {
            let found = recon_core::correlate(product, version);
            let slot = cve_matches.entry(address).or_default();
            for cve in found {
                if slot.iter().any(|existing| existing.id == cve.id) {
                    continue;
                }
                slot.push(NotedCve {
                    id: cve.id,
                    severity: cve.severity,
                    summary: cve.summary,
                    product: product.clone(),
                    version: version.clone(),
                });
            }
        }
    }
}

/// Bilan d'une machine, suivi de ce que ses bannières ont permis d'établir.
fn host_events(
    address: IpAddr,
    reachability: Reachability,
    tally: PortTally,
    icmp: Option<IcmpState>,
    os: Option<&OsHint>,
    cves: &[NotedCve],
) -> Vec<EngineEvent> {
    let mut events = vec![EngineEvent::HostObserved {
        address,
        reachability,
        tally,
        icmp,
    }];
    if let Some(os) = os {
        events.push(EngineEvent::OsIdentified {
            address,
            family: os.family.to_owned(),
            detail: os.detail.to_owned(),
        });
    }
    for cve in cves {
        events.push(EngineEvent::CveMatched {
            address,
            cve_id: cve.id.to_owned(),
            severity: cve.severity.to_owned(),
            summary: cve.summary.to_owned(),
            product: cve.product.clone(),
            version: cve.version.clone(),
        });
    }
    events
}
