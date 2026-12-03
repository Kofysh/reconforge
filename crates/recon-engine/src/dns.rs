//! Résolution inverse des noms d'hôtes.
//!
//! La bibliothèque standard ne propose pas de requête PTR : `lookup_host` ne
//! fait que la résolution directe. L'appel système `getnameinfo` exigerait du
//! code `unsafe`, interdit au niveau du workspace. D'où le recours à un
//! résolveur dédié.
//!
//! # Hors du chemin critique
//!
//! La résolution est tentée une seule fois par machine effectivement
//! détectée, jamais par port, et toujours sous un délai court. Un serveur DNS
//! lent ou absent ne doit pas ralentir un scan : l'absence de nom est un
//! résultat parfaitement acceptable, et de loin le plus fréquent sur un
//! laboratoire.

use std::net::IpAddr;
use std::time::Duration;

use hickory_resolver::TokioResolver;
use hickory_resolver::proto::rr::RData;

/// Résolveur inverse, partagé par toutes les sondes d'un scan.
#[derive(Clone)]
pub(crate) struct ReverseResolver {
    resolver: TokioResolver,
    timeout: Duration,
}

impl std::fmt::Debug for ReverseResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReverseResolver")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl ReverseResolver {
    /// Construit un résolveur à partir de la configuration du système.
    ///
    /// Renvoie `None` si le système n'expose aucune configuration exploitable
    /// — cas d'un conteneur minimal, par exemple. L'absence de résolveur n'est
    /// pas une erreur : le scan se poursuit sans nom d'hôte.
    pub(crate) fn from_system(timeout: Duration) -> Option<Self> {
        let resolver = TokioResolver::builder_tokio()
            .inspect_err(|error| {
                tracing::debug!(%error, "aucune configuration DNS exploitable");
            })
            .ok()?
            .build()
            .ok()?;
        Some(Self { resolver, timeout })
    }

    /// Cherche le nom associé à une adresse.
    ///
    /// Renvoie `None` dès que la réponse tarde, échoue ou n'existe pas. Aucun
    /// de ces cas n'est signalé comme une erreur : ne pas avoir de nom est
    /// l'état normal d'une machine de laboratoire.
    pub(crate) async fn lookup(&self, address: IpAddr) -> Option<String> {
        let query = reverse_name(address);
        let lookup = tokio::time::timeout(self.timeout, self.resolver.reverse_lookup(query))
            .await
            .ok()?
            .ok()?;
        let name = lookup
            .answers()
            .iter()
            .find_map(|record| match &record.data {
                RData::PTR(ptr) => Some(ptr.to_utf8()),
                _ => None,
            })?;
        let trimmed = name.trim_end_matches('.').to_owned();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    }
}

/// Construit le nom de domaine interrogé pour une résolution inverse.
///
/// Le DNS ne sait pas interroger une adresse : il faut lui demander un nom.
/// La convention consiste à retourner l'adresse et à la placer sous un domaine
/// spécial.
///
/// * IPv4 : les quatre octets en décimal, dans l'ordre inverse, sous
///   `in-addr.arpa`. `192.168.1.10` devient `10.1.168.192.in-addr.arpa.`
/// * IPv6 : les trente-deux quartets en hexadécimal, dans l'ordre inverse,
///   sous `ip6.arpa`.
fn reverse_name(address: IpAddr) -> String {
    match address {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa.")
        }
        IpAddr::V6(v6) => {
            let mut name = String::with_capacity(72);
            for byte in v6.octets().iter().rev() {
                name.push_str(&format!("{:x}.{:x}.", byte & 0x0f, byte >> 4));
            }
            name.push_str("ip6.arpa.");
            name
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Le nom interrogé suit la convention `in-addr.arpa` : les octets sont
    /// retournés. Une erreur d'ordre interrogerait une tout autre adresse.
    #[test]
    fn an_ipv4_reverse_name_has_its_octets_reversed() {
        assert_eq!(
            reverse_name("192.168.1.10".parse().unwrap()),
            "10.1.168.192.in-addr.arpa."
        );
        assert_eq!(
            reverse_name("127.0.0.1".parse().unwrap()),
            "1.0.0.127.in-addr.arpa."
        );
    }

    /// En IPv6, ce sont les quartets — et non les octets — qui sont retournés,
    /// soit trente-deux étiquettes sous `ip6.arpa`.
    #[test]
    fn an_ipv6_reverse_name_reverses_nibbles() {
        let name = reverse_name("2001:db8::1".parse().unwrap());
        assert!(name.ends_with("ip6.arpa."), "{name}");
        assert!(name.starts_with("1.0.0.0."), "{name}");
        let labels = name.trim_end_matches("ip6.arpa.").matches('.').count();
        assert_eq!(labels, 32, "trente-deux quartets attendus : {name}");
    }

    /// La construction ne doit jamais faire échouer un scan : sans
    /// configuration DNS, on se passe simplement de noms d'hôtes.
    #[tokio::test]
    async fn building_the_resolver_never_panics() {
        let _ = ReverseResolver::from_system(Duration::from_millis(100));
    }

    /// Une adresse sans enregistrement PTR ne doit produire ni nom ni erreur.
    #[tokio::test]
    async fn an_address_without_a_name_yields_none() {
        let Some(resolver) = ReverseResolver::from_system(Duration::from_millis(300)) else {
            return;
        };
        // Adresse de documentation : par définition sans enregistrement PTR.
        let found = resolver.lookup("203.0.113.1".parse().unwrap()).await;
        assert!(found.is_none(), "obtenu {found:?}");
    }

    /// Un résolveur injoignable doit rendre la main sous le délai imparti, et
    /// non retenir la sonde.
    #[tokio::test]
    async fn a_slow_resolver_does_not_hold_the_probe() {
        let Some(resolver) = ReverseResolver::from_system(Duration::from_millis(200)) else {
            return;
        };
        let started = std::time::Instant::now();
        let _ = resolver.lookup("198.51.100.42".parse().unwrap()).await;
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "la résolution a duré {:?}",
            started.elapsed()
        );
    }
}
