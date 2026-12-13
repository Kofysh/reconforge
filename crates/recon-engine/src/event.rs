//! Événements émis par le moteur pendant un scan.
//!
//! Le moteur ne persiste rien et n'appelle personne : il publie ce qu'il
//! observe sur un canal et laisse son appelant décider. Le même flux alimente
//! la persistance et la progression affichée dans le navigateur.

use std::net::IpAddr;
use std::time::Duration;

use recon_core::{IcmpState, Reachability, ServiceEvidence};

use crate::tls::CertificateInfo;

/// Issue d'un scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanOutcome {
    /// Toutes les sondes prévues ont été effectuées.
    Completed,
    /// Annulé sur demande. Les observations déjà émises restent valides.
    Cancelled,
    /// Le consommateur d'événements a disparu : poursuivre serait inutile.
    ConsumerGone,
}

/// Bilan des sondes effectuées sur une machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PortTally {
    /// Ports ayant accepté une connexion.
    pub open: u32,
    /// Ports ayant répondu par un refus explicite.
    pub closed: u32,
    /// Ports n'ayant pas répondu avant l'expiration du délai.
    pub filtered: u32,
    /// Sondes pour lesquelles le réseau a signalé la machine injoignable.
    pub unreachable: u32,
}

impl PortTally {
    /// Nombre total de sondes comptabilisées.
    #[must_use]
    pub const fn total(self) -> u32 {
        self.open + self.closed + self.filtered + self.unreachable
    }

    /// Ce que ce bilan permet de conclure sur la machine.
    ///
    /// Un refus explicite prouve la présence de la machine autant qu'un port
    /// ouvert : les deux supposent une réponse. L'absence de réponse ne
    /// prouve rien, et n'est donc jamais rapportée comme une machine éteinte.
    #[must_use]
    pub const fn reachability(self) -> Reachability {
        if self.open > 0 || self.closed > 0 {
            Reachability::Responsive
        } else if self.unreachable > 0 {
            Reachability::Unreachable
        } else {
            Reachability::Unresponsive
        }
    }
}

/// Un événement du moteur.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineEvent {
    /// Émis une fois, avant la première sonde.
    ///
    /// Les compteurs sont en `u64` et non en `u128` : les plafonds du moteur
    /// les bornent très en deçà, et un entier au-delà de 2⁵³ perdrait de la
    /// précision une fois sérialisé vers un client JavaScript.
    Started {
        /// Nombre d'adresses à parcourir.
        addresses: u64,
        /// Nombre de ports par adresse.
        ports: u32,
        /// Nombre total de sondes prévues.
        probes: u64,
    },

    /// Un port accepte les connexions.
    ///
    /// Seuls les ports ouverts font l'objet d'un événement individuel. Les
    /// ports fermés, filtrés ou injoignables sont comptabilisés dans
    /// [`EngineEvent::HostObserved`] : un `/24` sur cent ports produirait
    /// sinon plus de vingt mille événements, dont l'immense majorité sans
    /// valeur pour l'inventaire.
    PortOpen {
        /// Machine concernée.
        address: IpAddr,
        /// Port ouvert.
        port: u16,
        /// Durée écoulée jusqu'à l'établissement de la connexion.
        latency: Duration,
        /// Ce que l'on a pu établir sur le service.
        ///
        /// Contient au plus deux entrées : la bannière effectivement lue,
        /// lorsqu'elle existe, et la déduction d'après le numéro de port. Leur
        /// champ `source` dit laquelle est une observation.
        services: Vec<ServiceEvidence>,
    },

    /// Une sonde n'a pas pu être effectuée pour une raison **locale**.
    ///
    /// Typiquement un épuisement des descripteurs de fichiers. Cet événement
    /// existe précisément pour ne pas déclarer « filtré » ce qui relève d'une
    /// limite de la machine qui scanne, et non d'une observation du réseau.
    ProbeFailed {
        /// Machine concernée.
        address: IpAddr,
        /// Port concerné.
        port: u16,
        /// Cause, telle que rapportée par le système.
        reason: String,
    },

    /// Bilan d'une machine, émis une fois toutes ses sondes terminées.
    HostObserved {
        /// Machine concernée.
        address: IpAddr,
        /// Conclusion tirée du bilan, ICMP compris lorsqu'il a été sondé.
        reachability: Reachability,
        /// Décompte par état de port.
        tally: PortTally,
        /// Sonde ICMP, absente lorsque le TCP avait déjà prouvé la présence.
        icmp: Option<IcmpState>,
    },

    /// Système reconnu dans une bannière observée.
    OsIdentified {
        /// Machine concernée.
        address: IpAddr,
        /// Famille stable : `linux`, `windows`, `bsd` ou `appliance`.
        family: String,
        /// Nom lisible.
        detail: String,
    },

    /// Avis du catalogue embarqué correspondant à une version observée.
    ///
    /// Ce n'est pas une procédure d'exploitation : l'identifiant, la gravité
    /// et un résumé suffisent à l'opérateur pour décider d'une mise à jour.
    CveMatched {
        /// Machine concernée.
        address: IpAddr,
        /// Identifiant public.
        cve_id: String,
        /// Gravité stable.
        severity: String,
        /// Résumé, sans mode opératoire.
        summary: String,
        /// Logiciel observé.
        product: String,
        /// Version observée.
        version: String,
    },

    /// Un nom d'hôte a été résolu.
    ///
    /// Émis après les sondes, une fois les machines détectées connues : la
    /// résolution ne doit ni ralentir le scan, ni retarder la publication des
    /// ports découverts.
    HostnameResolved {
        /// Machine concernée.
        address: IpAddr,
        /// Nom trouvé.
        hostname: String,
    },

    /// Une adresse MAC a été trouvée dans le cache de voisinage du noyau.
    ///
    /// Seules les machines du même segment de niveau 2 y figurent : au-delà
    /// d'un routeur, le cache ne contient que l'adresse du routeur. L'absence
    /// de MAC est donc le cas le plus fréquent, et n'est pas une erreur.
    MacResolved {
        /// Machine concernée.
        address: IpAddr,
        /// Adresse matérielle.
        mac: String,
    },

    /// Un certificat TLS a été observé.
    ///
    /// Émis après les sondes, uniquement si l'inspection TLS est activée.
    /// Contrairement au reste du moteur, l'obtenir a exigé d'émettre un
    /// `ClientHello` : c'est inhérent au protocole.
    CertificateObserved {
        /// Machine concernée.
        address: IpAddr,
        /// Port concerné.
        port: u16,
        /// Ce que le certificat révèle.
        certificate: CertificateInfo,
    },

    /// Avancement, émis par paliers.
    Progress {
        /// Sondes terminées.
        done: u64,
        /// Sondes prévues.
        total: u64,
    },

    /// Émis une fois, en dernier.
    Finished {
        /// Issue du scan.
        outcome: ScanOutcome,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_open_port_proves_the_host_is_up() {
        let tally = PortTally {
            open: 1,
            filtered: 99,
            ..PortTally::default()
        };
        assert_eq!(tally.reachability(), Reachability::Responsive);
    }

    /// Un refus explicite est une réponse : il prouve la présence autant
    /// qu'un port ouvert.
    #[test]
    fn a_refusal_also_proves_the_host_is_up() {
        let tally = PortTally {
            closed: 1,
            filtered: 99,
            ..PortTally::default()
        };
        assert_eq!(tally.reachability(), Reachability::Responsive);
    }

    /// Aucune réponse ne permet pas de conclure que la machine est éteinte.
    #[test]
    fn silence_is_never_reported_as_down() {
        let tally = PortTally {
            filtered: 100,
            ..PortTally::default()
        };
        assert_eq!(tally.reachability(), Reachability::Unresponsive);
    }

    #[test]
    fn a_network_refusal_is_distinguished_from_silence() {
        let tally = PortTally {
            unreachable: 100,
            ..PortTally::default()
        };
        assert_eq!(tally.reachability(), Reachability::Unreachable);
    }

    #[test]
    fn the_tally_totals_every_probe() {
        let tally = PortTally {
            open: 1,
            closed: 2,
            filtered: 3,
            unreachable: 4,
        };
        assert_eq!(tally.total(), 10);
    }
}
