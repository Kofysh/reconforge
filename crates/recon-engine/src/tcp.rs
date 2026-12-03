//! Sondage d'un port TCP par connexion complète.
//!
//! La méthode est celle du *TCP connect* : on laisse le système achever la
//! poignée de main à trois temps. C'est la technique la plus bruyante et la
//! plus visible qui soit — elle apparaît dans les journaux de la cible — et
//! c'est un choix assumé pour un outil d'audit autorisé. Aucun paquet n'est
//! forgé, aucun privilège n'est requis.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use recon_core::{PortState, ServiceEvidence};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// Résultat d'une sonde.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProbeOutcome {
    /// Le réseau a fourni un signal exploitable.
    Observed {
        /// État déduit de ce signal.
        state: PortState,
        /// Temps écoulé jusqu'au signal.
        latency: Duration,
        /// Ce que l'on a pu établir sur le service, de la simple déduction
        /// d'après le port jusqu'à la bannière effectivement lue.
        ///
        /// Peut contenir les deux : la déduction garde sa valeur indicative
        /// lorsqu'une bannière arrive sans pouvoir être identifiée.
        services: Vec<ServiceEvidence>,
    },
    /// L'annulation est intervenue avant toute conclusion.
    Cancelled,
    /// La sonde a échoué pour une raison locale à la machine qui scanne.
    ///
    /// Jamais confondu avec un port filtré : l'épuisement des descripteurs de
    /// fichiers n'apprend rien sur la cible.
    LocalFailure {
        /// Cause rapportée par le système.
        reason: String,
    },
}

/// Réglages de l'identification de service.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ServiceProbe {
    /// Lire ce que le service annonce spontanément.
    pub(crate) read_banners: bool,
    /// Durée d'attente d'une bannière.
    pub(crate) banner_timeout: Duration,
}

/// Sonde un port, en respectant le délai et l'annulation.
pub(crate) async fn probe_port(
    address: IpAddr,
    port: u16,
    connect_timeout: Duration,
    service_probe: ServiceProbe,
    cancel: &CancellationToken,
) -> ProbeOutcome {
    let target = SocketAddr::new(address, port);
    let started = Instant::now();

    tokio::select! {
        biased;
        () = cancel.cancelled() => ProbeOutcome::Cancelled,
        result = tokio::time::timeout(connect_timeout, TcpStream::connect(target)) => {
            let latency = started.elapsed();
            match result {
                // Le délai a expiré sans aucune réponse. Indéterminé : la
                // cible peut être filtrée, ou simplement lente.
                Err(_elapsed) => ProbeOutcome::Observed {
                    state: PortState::Filtered,
                    latency,
                    services: Vec::new(),
                },
                // La poignée de main a abouti.
                Ok(Ok(mut stream)) => {
                    let mut services = Vec::new();
                    if service_probe.read_banners
                        && let Some(raw) =
                            read_banner(&mut stream, service_probe.banner_timeout, cancel).await
                        && let Some(evidence) = crate::banner::parse(&raw)
                    {
                        services.push(evidence);
                    }
                    // La déduction d'après le port garde sa valeur indicative,
                    // et reste marquée comme telle.
                    if let Some(guess) = ServiceEvidence::from_port(port) {
                        services.push(guess);
                    }
                    // Fermeture : la connexion n'a servi qu'à constater que le
                    // port accepte les connexions, et à écouter ce qu'il
                    // annonce de lui-même.
                    drop(stream);
                    ProbeOutcome::Observed {
                        state: PortState::Open,
                        latency,
                        services,
                    }
                }
                Ok(Err(error)) => classify(&error, latency),
            }
        }
    }
}

/// Traduit une erreur système en observation, ou en échec local.
///
/// Chaque état renvoyé correspond à un signal réseau distinct. Aucun n'est
/// déduit d'un autre, et tout ce qui n'est pas reconnu comme un signal de la
/// cible est rapporté comme un échec local plutôt que rangé par défaut dans
/// « filtré ».
fn classify(error: &io::Error, latency: Duration) -> ProbeOutcome {
    let state = match error.kind() {
        // La cible a répondu par un RST : rien n'écoute, mais elle est là.
        io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset => PortState::Closed,
        // Le réseau a explicitement signalé la machine comme injoignable.
        // Cela ne dit rien du port lui-même.
        io::ErrorKind::HostUnreachable | io::ErrorKind::NetworkUnreachable => {
            PortState::Unreachable
        }
        // Délai atteint au niveau du système avant le nôtre.
        io::ErrorKind::TimedOut => PortState::Filtered,
        _ => {
            return ProbeOutcome::LocalFailure {
                reason: error.to_string(),
            };
        }
    };
    ProbeOutcome::Observed {
        state,
        latency,
        services: Vec::new(),
    }
}

/// Lit ce que le service annonce spontanément, sans rien émettre.
///
/// La lecture est bornée en octets et en durée : un service bavard ou
/// malveillant ne doit pouvoir ni retenir la sonde, ni remplir la mémoire.
/// L'absence de bannière n'est pas un échec — la plupart des protocoles
/// attendent que le client parle en premier.
async fn read_banner(
    stream: &mut TcpStream,
    banner_timeout: Duration,
    cancel: &CancellationToken,
) -> Option<Vec<u8>> {
    let mut buffer = vec![0_u8; crate::banner::MAX_BANNER_BYTES];
    let read = tokio::select! {
        biased;
        () = cancel.cancelled() => return None,
        result = tokio::time::timeout(banner_timeout, stream.read(&mut buffer)) => result,
    };
    match read {
        Ok(Ok(count)) if count > 0 => {
            buffer.truncate(count);
            Some(buffer)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classify_kind(kind: io::ErrorKind) -> ProbeOutcome {
        classify(&io::Error::new(kind, "test"), Duration::from_millis(1))
    }

    fn observed_state(outcome: &ProbeOutcome) -> PortState {
        match outcome {
            ProbeOutcome::Observed { state, .. } => *state,
            other => panic!("observation attendue, obtenu {other:?}"),
        }
    }

    #[test]
    fn a_refusal_means_the_port_is_closed() {
        assert_eq!(
            observed_state(&classify_kind(io::ErrorKind::ConnectionRefused)),
            PortState::Closed
        );
    }

    #[test]
    fn an_unreachable_network_is_not_a_closed_port() {
        for kind in [
            io::ErrorKind::HostUnreachable,
            io::ErrorKind::NetworkUnreachable,
        ] {
            assert_eq!(
                observed_state(&classify_kind(kind)),
                PortState::Unreachable,
                "pour {kind:?}"
            );
        }
    }

    #[test]
    fn a_system_timeout_is_undetermined() {
        assert_eq!(
            observed_state(&classify_kind(io::ErrorKind::TimedOut)),
            PortState::Filtered
        );
    }

    /// Un épuisement de descripteurs de fichiers est une limite de la machine
    /// qui scanne. Le rapporter comme « filtré » inventerait une observation.
    #[test]
    fn a_local_exhaustion_is_never_reported_as_filtered() {
        let outcome = classify(
            &io::Error::from_raw_os_error(24), // EMFILE
            Duration::from_millis(1),
        );
        assert!(
            matches!(outcome, ProbeOutcome::LocalFailure { .. }),
            "obtenu {outcome:?}"
        );
    }

    #[test]
    fn an_unknown_error_is_reported_rather_than_guessed() {
        let outcome = classify_kind(io::ErrorKind::PermissionDenied);
        assert!(
            matches!(outcome, ProbeOutcome::LocalFailure { .. }),
            "obtenu {outcome:?}"
        );
    }
}
