//! Préparation et autorisation d'un scan.
//!
//! [`ScanPlan`] n'a qu'un seul constructeur, [`ScanPlan::authorize`], et
//! [`crate::run_scan`] n'accepte rien d'autre. Il est donc impossible, par
//! construction, de lancer un scan sur une cible qui n'a pas franchi le
//! contrôle de périmètre : l'oubli d'une vérification ne compile pas.

use std::num::NonZeroU32;
use std::time::Duration;

use recon_core::{IpCidr, PortSpec, PortSpecError, ScopeError, ScopePolicy};

/// Plafonds imposés par le serveur, non franchissables par une requête.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineLimits {
    /// Sondes simultanées autorisées.
    ///
    /// Chaque connexion TCP en cours occupe un descripteur de fichier : au-delà
    /// de la limite du système, les sondes échouent pour une raison locale et
    /// non parce que le réseau a répondu quelque chose.
    pub max_concurrency: usize,
    /// Ports admis pour un scan.
    pub max_ports_per_scan: u32,
    /// Sondes admises pour un scan, soit adresses × ports.
    ///
    /// Borne le travail réel, là où la limite d'adresses ne borne que la
    /// taille de la cible.
    ///
    /// Compté en `u128` : un bloc IPv6 multiplié par une plage de ports
    /// déborde largement d'un `u64`, et c'est précisément le cas qu'il faut
    /// pouvoir refuser sans déborder en chemin.
    pub max_probes_per_scan: u128,
}

impl Default for EngineLimits {
    fn default() -> Self {
        Self {
            max_concurrency: 1024,
            max_ports_per_scan: 65_535,
            max_probes_per_scan: 50_000,
        }
    }
}

/// Ce qu'un appelant demande.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanRequest {
    /// Bloc d'adresses à parcourir.
    pub target: IpCidr,
    /// Ports à sonder sur chaque adresse.
    pub ports: PortSpec,
    /// Sondes simultanées souhaitées.
    pub concurrency: usize,
    /// Délai au-delà duquel une connexion est abandonnée.
    pub connect_timeout: Duration,
    /// Tentatives de connexion par seconde, ou `None` pour ne pas limiter.
    ///
    /// L'unité est la tentative de connexion et non le paquet : une tentative
    /// TCP produit un nombre de paquets variable selon son issue.
    pub connection_attempts_per_second: Option<NonZeroU32>,
    /// Lire ce que les services annoncent spontanément.
    ///
    /// Strictement passif : aucune charge utile n'est émise. C'est ce qui
    /// permet de distinguer un service réellement identifié d'un service
    /// simplement supposé d'après son numéro de port.
    pub read_banners: bool,
    /// Durée d'attente d'une bannière, en millisecondes.
    pub banner_timeout_ms: u64,
    /// Chercher le nom d'hôte des machines détectées.
    pub resolve_hostnames: bool,
    /// Durée d'attente d'une résolution, en millisecondes.
    pub dns_timeout_ms: u64,
    /// Chercher l'adresse MAC des machines détectées dans le cache de
    /// voisinage du noyau.
    ///
    /// N'émet aucun paquet : le noyau a déjà rempli ce cache en contactant les
    /// machines. N'aboutit que sur le même segment de niveau 2.
    pub read_mac_addresses: bool,
    /// Inspecter les certificats TLS des ports qui s'y prêtent.
    ///
    /// **Seule exception à la passivité de ReconForge** : une négociation TLS
    /// exige par nature que le client parle en premier. Activer cette option,
    /// c'est accepter d'émettre un `ClientHello` vers les ports concernés.
    pub inspect_tls: bool,
}

/// Refus opposé à une demande de scan.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PlanError {
    /// La cible n'a pas passé le contrôle de périmètre.
    #[error(transparent)]
    Scope(#[from] ScopeError),

    /// La spécification de ports dépasse la limite.
    #[error(transparent)]
    Ports(#[from] PortSpecError),

    /// Une concurrence nulle ne ferait jamais progresser le scan.
    #[error("la concurrence doit être d'au moins 1")]
    ZeroConcurrency,

    /// La concurrence demandée dépasse le plafond du serveur.
    #[error("concurrence demandée de {requested}, au-delà du plafond de {limit}")]
    ConcurrencyAboveLimit {
        /// Valeur demandée.
        requested: usize,
        /// Plafond du serveur.
        limit: usize,
    },

    /// Un délai nul abandonnerait chaque connexion avant toute réponse.
    #[error("le délai d'expiration doit être strictement positif")]
    ZeroTimeout,

    /// Le travail demandé dépasse le plafond du serveur.
    #[error("le scan demanderait {requested} sondes, au-delà du plafond de {limit}")]
    TooManyProbes {
        /// Sondes qu'exigerait la demande.
        requested: u128,
        /// Plafond du serveur.
        limit: u128,
    },
}

/// Une demande autorisée, prête à être exécutée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanPlan {
    target: IpCidr,
    ports: PortSpec,
    concurrency: usize,
    connect_timeout: Duration,
    connection_attempts_per_second: Option<NonZeroU32>,
    read_banners: bool,
    banner_timeout: Duration,
    resolve_hostnames: bool,
    dns_timeout: Duration,
    read_mac_addresses: bool,
    inspect_tls: bool,
    authorized_by: IpCidr,
    probes: u128,
}

impl ScanPlan {
    /// Vérifie la demande et produit un plan exécutable.
    ///
    /// # Ordre des contrôles
    ///
    /// Le périmètre est vérifié en premier : une cible interdite est refusée
    /// pour cette raison seule, sans que la réponse renseigne au passage sur
    /// les plafonds internes du serveur.
    ///
    /// # Erreurs
    ///
    /// Voir [`PlanError`].
    pub fn authorize(
        policy: &ScopePolicy,
        limits: EngineLimits,
        request: ScanRequest,
    ) -> Result<Self, PlanError> {
        let scope = policy.authorize(request.target)?;
        request.ports.ensure_within(limits.max_ports_per_scan)?;

        if request.concurrency == 0 {
            return Err(PlanError::ZeroConcurrency);
        }
        if request.concurrency > limits.max_concurrency {
            return Err(PlanError::ConcurrencyAboveLimit {
                requested: request.concurrency,
                limit: limits.max_concurrency,
            });
        }
        if request.connect_timeout.is_zero() {
            return Err(PlanError::ZeroTimeout);
        }

        let probes = request
            .target
            .address_count()
            .saturating_mul(u128::from(request.ports.count()));
        if probes > limits.max_probes_per_scan {
            return Err(PlanError::TooManyProbes {
                requested: probes,
                limit: limits.max_probes_per_scan,
            });
        }

        Ok(Self {
            target: request.target,
            ports: request.ports,
            concurrency: request.concurrency,
            connect_timeout: request.connect_timeout,
            connection_attempts_per_second: request.connection_attempts_per_second,
            read_banners: request.read_banners,
            banner_timeout: Duration::from_millis(request.banner_timeout_ms.max(1)),
            resolve_hostnames: request.resolve_hostnames,
            dns_timeout: Duration::from_millis(request.dns_timeout_ms.max(1)),
            read_mac_addresses: request.read_mac_addresses,
            inspect_tls: request.inspect_tls,
            authorized_by: scope.cidr,
            probes,
        })
    }

    /// Bloc d'adresses à parcourir.
    #[must_use]
    pub const fn target(&self) -> IpCidr {
        self.target
    }

    /// Ports à sonder.
    #[must_use]
    pub const fn ports(&self) -> &PortSpec {
        &self.ports
    }

    /// Sondes simultanées retenues.
    #[must_use]
    pub const fn concurrency(&self) -> usize {
        self.concurrency
    }

    /// Délai par connexion.
    #[must_use]
    pub const fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    /// Limitation de débit retenue.
    #[must_use]
    pub const fn connection_attempts_per_second(&self) -> Option<NonZeroU32> {
        self.connection_attempts_per_second
    }

    /// Indique si les bannières doivent être lues.
    #[must_use]
    pub const fn read_banners(&self) -> bool {
        self.read_banners
    }

    /// Durée d'attente d'une bannière.
    #[must_use]
    pub const fn banner_timeout(&self) -> Duration {
        self.banner_timeout
    }

    /// Indique si les noms d'hôtes doivent être cherchés.
    #[must_use]
    pub const fn resolve_hostnames(&self) -> bool {
        self.resolve_hostnames
    }

    /// Durée d'attente d'une résolution.
    #[must_use]
    pub const fn dns_timeout(&self) -> Duration {
        self.dns_timeout
    }

    /// Indique si les adresses MAC doivent être cherchées.
    #[must_use]
    pub const fn read_mac_addresses(&self) -> bool {
        self.read_mac_addresses
    }

    /// Indique si les certificats TLS doivent être inspectés.
    #[must_use]
    pub const fn inspect_tls(&self) -> bool {
        self.inspect_tls
    }

    /// Périmètre autorisé ayant permis ce scan.
    ///
    /// Conservé pour que le scan garde la trace de ce qui l'a approuvé, même
    /// si la configuration change par la suite.
    #[must_use]
    pub const fn authorized_by(&self) -> IpCidr {
        self.authorized_by
    }

    /// Nombre total de sondes prévues.
    #[must_use]
    pub const fn probes(&self) -> u128 {
        self.probes
    }
}

#[cfg(test)]
mod tests {
    use recon_core::AuthorizedScope;

    use super::*;

    fn policy() -> ScopePolicy {
        ScopePolicy::new(
            vec![AuthorizedScope::new("10.0.0.0/8".parse().unwrap(), None)],
            65_536,
        )
    }

    fn request(target: &str, ports: &str) -> ScanRequest {
        ScanRequest {
            target: target.parse().unwrap(),
            ports: ports.parse().unwrap(),
            concurrency: 16,
            connect_timeout: Duration::from_millis(500),
            connection_attempts_per_second: None,
            read_banners: false,
            banner_timeout_ms: 300,
            resolve_hostnames: false,
            dns_timeout_ms: 300,
            read_mac_addresses: false,
            inspect_tls: false,
        }
    }

    #[test]
    fn an_authorized_request_yields_a_plan() {
        let plan = ScanPlan::authorize(
            &policy(),
            EngineLimits::default(),
            request("10.0.0.0/30", "80"),
        )
        .unwrap();
        assert_eq!(plan.probes(), 4);
        assert_eq!(plan.authorized_by(), "10.0.0.0/8".parse().unwrap());
    }

    #[test]
    fn an_out_of_scope_target_is_refused() {
        let error = ScanPlan::authorize(
            &policy(),
            EngineLimits::default(),
            request("192.168.1.0/24", "80"),
        )
        .unwrap_err();
        assert!(matches!(error, PlanError::Scope(_)), "obtenu {error:?}");
    }

    #[test]
    fn a_zero_concurrency_is_refused() {
        let mut r = request("10.0.0.1/32", "80");
        r.concurrency = 0;
        assert_eq!(
            ScanPlan::authorize(&policy(), EngineLimits::default(), r).unwrap_err(),
            PlanError::ZeroConcurrency
        );
    }

    /// Le plafond de concurrence protège les descripteurs de fichiers de la
    /// machine qui scanne : une requête ne peut pas le relever.
    #[test]
    fn concurrency_above_the_server_ceiling_is_refused() {
        let limits = EngineLimits {
            max_concurrency: 32,
            ..EngineLimits::default()
        };
        let mut r = request("10.0.0.1/32", "80");
        r.concurrency = 33;
        assert_eq!(
            ScanPlan::authorize(&policy(), limits, r).unwrap_err(),
            PlanError::ConcurrencyAboveLimit {
                requested: 33,
                limit: 32
            }
        );
    }

    #[test]
    fn a_zero_timeout_is_refused() {
        let mut r = request("10.0.0.1/32", "80");
        r.connect_timeout = Duration::ZERO;
        assert_eq!(
            ScanPlan::authorize(&policy(), EngineLimits::default(), r).unwrap_err(),
            PlanError::ZeroTimeout
        );
    }

    /// Une cible petite mais couvrant tous les ports représente malgré tout un
    /// travail considérable : c'est le plafond de sondes qui l'arrête, pas
    /// celui des adresses.
    #[test]
    fn a_small_target_on_every_port_is_still_bounded() {
        let limits = EngineLimits {
            max_probes_per_scan: 1_000,
            ..EngineLimits::default()
        };
        let error =
            ScanPlan::authorize(&policy(), limits, request("10.0.0.1/32", "1-65535")).unwrap_err();
        assert_eq!(
            error,
            PlanError::TooManyProbes {
                requested: 65_535,
                limit: 1_000
            }
        );
    }

    #[test]
    fn too_many_ports_are_refused() {
        let limits = EngineLimits {
            max_ports_per_scan: 10,
            ..EngineLimits::default()
        };
        let error =
            ScanPlan::authorize(&policy(), limits, request("10.0.0.1/32", "1-100")).unwrap_err();
        assert!(matches!(error, PlanError::Ports(_)), "obtenu {error:?}");
    }

    /// Le périmètre est contrôlé avant les plafonds : une cible interdite est
    /// refusée pour cette raison seule.
    #[test]
    fn scope_is_checked_before_the_server_ceilings() {
        let limits = EngineLimits {
            max_probes_per_scan: 1,
            ..EngineLimits::default()
        };
        let error = ScanPlan::authorize(&policy(), limits, request("192.168.0.0/16", "1-1000"))
            .unwrap_err();
        assert!(matches!(error, PlanError::Scope(_)), "obtenu {error:?}");
    }
}
