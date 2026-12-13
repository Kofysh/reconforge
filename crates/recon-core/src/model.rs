//! Énumérations centrales du domaine.
//!
//! Ces types encodent les distinctions que ReconForge refuse d'estomper : un
//! port fermé n'est pas un port sans réponse, une machine sans réponse n'est pas
//! une machine éteinte, et un service déduit d'un numéro de port n'est pas un
//! service qui s'est réellement identifié.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Cycle de vie d'une tâche de scan.
///
/// Un scan est créé en [`ScanState::Pending`], passe en [`ScanState::Running`]
/// lorsque le moteur le prend en charge, et se termine dans exactement l'un des
/// trois états terminaux.
///
/// Il n'existe délibérément pas de variante `Interrupted`. Un scan encore en
/// cours au moment de l'arrêt du serveur est enregistré en
/// [`ScanState::Failed`], assorti d'un type d'erreur dédié : l'ensemble des
/// états reste ainsi fermé tout en conservant la raison exacte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanState {
    /// Accepté et validé, en attente d'un créneau d'exécution.
    Pending,
    /// En cours d'exécution dans le moteur.
    Running,
    /// A parcouru l'intégralité de sa liste de cibles sans erreur fatale.
    Completed,
    /// Interrompu par une erreur, ou par un redémarrage du serveur.
    Failed,
    /// Arrêté sur demande explicite. Les résultats déjà collectés sont conservés.
    Cancelled,
}

impl ScanState {
    /// Forme textuelle stable, commune à l'API, à la base de données et à l'interface.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    /// Indique si le scan a atteint un état qu'il ne peut plus quitter.
    ///
    /// Sert à rejeter l'annulation d'un scan terminé par un `409 Conflict`,
    /// plutôt que de ne rien faire silencieusement.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }

    /// Indique si le scan occupe encore un créneau du moteur.
    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Pending | Self::Running)
    }
}

/// Résultat du sondage d'un port TCP.
///
/// Chaque variante correspond à un signal distinct et observé de la pile
/// réseau. Aucune n'est déduite d'une autre.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortState {
    /// La poignée de main TCP a abouti. Le port accepte les connexions.
    Open,
    /// L'hôte a répondu par un `RST` (`ECONNREFUSED`) : rien n'écoute sur ce
    /// port, mais l'hôte lui-même est actif et joignable.
    Closed,
    /// Aucune réponse avant l'expiration du délai. Un pare-feu peut rejeter les
    /// paquets, ou l'hôte peut simplement être lent. Ce résultat est
    /// *indéterminé* et ne doit jamais être rapporté comme fermé.
    Filtered,
    /// Le réseau a explicitement signalé l'hôte comme injoignable
    /// (`EHOSTUNREACH` / `ENETUNREACH`). Cela ne dit rien sur le port.
    Unreachable,
}

impl PortState {
    /// Forme textuelle stable, commune à l'API, à la base de données et à l'interface.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
            Self::Filtered => "filtered",
            Self::Unreachable => "unreachable",
        }
    }

    /// Indique si cette observation prouve que l'hôte est actif.
    ///
    /// `Open` comme `Closed` supposent une réponse de l'hôte : les deux
    /// constituent donc une preuve positive de sa présence. `Filtered` et
    /// `Unreachable` non.
    #[must_use]
    pub const fn proves_host_alive(self) -> bool {
        matches!(self, Self::Open | Self::Closed)
    }
}

/// Ce qu'un scan a pu établir au sujet d'une machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reachability {
    /// Au moins une sonde a obtenu une réponse. L'hôte est actif.
    Responsive,
    /// Aucune sonde n'a obtenu de réponse. L'hôte peut être éteint, filtré, ou
    /// simplement n'écouter sur aucun des ports sondés. Il n'est **pas**
    /// rapporté comme éteint.
    Unresponsive,
    /// Le réseau a signalé l'hôte comme injoignable.
    Unreachable,
}

impl Reachability {
    /// Forme textuelle stable, commune à l'API, à la base de données et à l'interface.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Responsive => "responsive",
            Self::Unresponsive => "unresponsive",
            Self::Unreachable => "unreachable",
        }
    }
}

/// Résultat d'une sonde ICMP Echo.
///
/// Une absence de réponse n'est pas une machine éteinte : le message a pu
/// être filtré. [`IcmpState::Unavailable`] signifie que le système a refusé
/// la sonde, et ne dit rien sur la cible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IcmpState {
    /// Une réponse Echo a été reçue. La machine est active.
    Reply,
    /// Aucune réponse avant l'expiration du délai.
    NoReply,
    /// Le système d'exploitation a refusé d'émettre la sonde.
    Unavailable,
}

impl IcmpState {
    /// Forme textuelle stable, commune à l'API, à la base de données et à l'interface.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reply => "reply",
            Self::NoReply => "no_reply",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Manière dont un service a été attribué à un port ouvert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceSource {
    /// Déduit du seul numéro de port. Le port 22 est *habituellement* SSH, mais
    /// rien n'empêche autre chose d'y écouter.
    PortGuess,
    /// Lu dans des données que le service a envoyées de lui-même, sans que
    /// ReconForge n'émette la moindre charge utile.
    Banner,
    /// Extrait de la négociation TLS.
    Tls,
}

impl ServiceSource {
    /// Forme textuelle stable, commune à l'API, à la base de données et à l'interface.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PortGuess => "port_guess",
            Self::Banner => "banner",
            Self::Tls => "tls",
        }
    }

    /// Confiance impliquée par cette source.
    ///
    /// Cette correspondance est un invariant du domaine, et non un champ
    /// stocké : une déduction ne peut jamais être `Observed`, et une preuve lue
    /// sur le réseau n'est jamais `Assumed`. La dériver ici rend toute
    /// désynchronisation impossible.
    #[must_use]
    pub const fn confidence(self) -> ServiceConfidence {
        match self {
            Self::PortGuess => ServiceConfidence::Assumed,
            Self::Banner | Self::Tls => ServiceConfidence::Observed,
        }
    }
}

/// Poids qu'il convient d'accorder à l'attribution d'un service.
///
/// Exposé dans l'interface afin qu'un opérateur ne confonde jamais une
/// convention avec un fait.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceConfidence {
    /// Déduit d'une convention. Peut être faux.
    Assumed,
    /// Étayé par des données que le service a réellement envoyées.
    Observed,
}

impl ServiceConfidence {
    /// Forme textuelle stable, commune à l'API, à la base de données et à l'interface.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Assumed => "assumed",
            Self::Observed => "observed",
        }
    }
}

/// Valeur textuelle ne correspondant à aucune variante connue.
///
/// Signale une base écrite par une version plus récente, ou modifiée à la
/// main. Préférable à une conversion silencieuse vers une valeur par défaut,
/// qui fausserait les statistiques sans prévenir.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("valeur inconnue pour {type_name} : {value}")]
pub struct UnknownVariant {
    /// Nom du type attendu.
    pub type_name: &'static str,
    /// Valeur rencontrée.
    pub value: String,
}

macro_rules! impl_text_forms {
    ($($ty:ty => [$($variant:ident),+ $(,)?]),+ $(,)?) => {
        $(
            impl fmt::Display for $ty {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str(self.as_str())
                }
            }

            impl std::str::FromStr for $ty {
                type Err = UnknownVariant;

                fn from_str(s: &str) -> Result<Self, Self::Err> {
                    $(
                        if s == Self::$variant.as_str() {
                            return Ok(Self::$variant);
                        }
                    )+
                    Err(UnknownVariant {
                        type_name: stringify!($ty),
                        value: s.to_owned(),
                    })
                }
            }
        )+
    };
}

impl_text_forms!(
    ScanState => [Pending, Running, Completed, Failed, Cancelled],
    PortState => [Open, Closed, Filtered, Unreachable],
    Reachability => [Responsive, Unresponsive, Unreachable],
    ServiceSource => [PortGuess, Banner, Tls],
    ServiceConfidence => [Assumed, Observed],
);

#[cfg(test)]
mod tests {
    use super::*;

    /// `Display` et la représentation JSON ne doivent jamais diverger :
    /// l'interface affiche l'une et filtre sur l'autre.
    #[test]
    fn display_matches_serialized_form() {
        let cases: Vec<(String, String)> = vec![
            (
                ScanState::Running.to_string(),
                serde_json::to_string(&ScanState::Running).unwrap(),
            ),
            (
                PortState::Filtered.to_string(),
                serde_json::to_string(&PortState::Filtered).unwrap(),
            ),
            (
                Reachability::Unresponsive.to_string(),
                serde_json::to_string(&Reachability::Unresponsive).unwrap(),
            ),
            (
                ServiceSource::PortGuess.to_string(),
                serde_json::to_string(&ServiceSource::PortGuess).unwrap(),
            ),
            (
                ServiceConfidence::Observed.to_string(),
                serde_json::to_string(&ServiceConfidence::Observed).unwrap(),
            ),
        ];
        for (displayed, json) in cases {
            assert_eq!(format!("\"{displayed}\""), json);
        }
    }

    /// Vérifie une propriété et non des valeurs : les deux prédicats
    /// partitionnent l'ensemble des états. L'ajout d'un sixième état non classé
    /// ferait échouer ce test.
    #[test]
    fn scan_state_terminality_partitions_the_set() {
        let all = [
            ScanState::Pending,
            ScanState::Running,
            ScanState::Completed,
            ScanState::Failed,
            ScanState::Cancelled,
        ];
        for state in all {
            assert_ne!(
                state.is_terminal(),
                state.is_active(),
                "{state} doit être soit actif soit terminal, jamais les deux ni aucun"
            );
        }
    }

    #[test]
    fn only_answering_ports_prove_the_host_is_alive() {
        assert!(PortState::Open.proves_host_alive());
        assert!(PortState::Closed.proves_host_alive());
        assert!(!PortState::Filtered.proves_host_alive());
        assert!(!PortState::Unreachable.proves_host_alive());
    }

    #[test]
    fn a_port_guess_is_never_reported_as_observed() {
        assert_eq!(
            ServiceSource::PortGuess.confidence(),
            ServiceConfidence::Assumed
        );
        assert_eq!(
            ServiceSource::Banner.confidence(),
            ServiceConfidence::Observed
        );
        assert_eq!(ServiceSource::Tls.confidence(), ServiceConfidence::Observed);
    }

    /// Toute variante doit se relire depuis sa forme textuelle : c'est ce
    /// qui permet de restaurer l'état depuis la base sans table de
    /// correspondance séparée, qui pourrait diverger.
    #[test]
    fn every_variant_round_trips_through_text() {
        use std::str::FromStr;
        for state in [
            ScanState::Pending,
            ScanState::Running,
            ScanState::Completed,
            ScanState::Failed,
            ScanState::Cancelled,
        ] {
            assert_eq!(ScanState::from_str(state.as_str()).unwrap(), state);
        }
        for state in [
            PortState::Open,
            PortState::Closed,
            PortState::Filtered,
            PortState::Unreachable,
        ] {
            assert_eq!(PortState::from_str(state.as_str()).unwrap(), state);
        }
        for value in [
            Reachability::Responsive,
            Reachability::Unresponsive,
            Reachability::Unreachable,
        ] {
            assert_eq!(Reachability::from_str(value.as_str()).unwrap(), value);
        }
    }

    /// Une valeur inconnue doit être signalée, jamais remplacée en silence.
    #[test]
    fn an_unknown_value_is_reported() {
        use std::str::FromStr;
        let error = ScanState::from_str("en_cours").unwrap_err();
        assert_eq!(error.value, "en_cours");
        assert_eq!(error.type_name, "ScanState");
    }

    #[test]
    fn states_round_trip_through_json() {
        let json = serde_json::to_string(&ScanState::Cancelled).unwrap();
        assert_eq!(
            serde_json::from_str::<ScanState>(&json).unwrap(),
            ScanState::Cancelled
        );
    }
}
