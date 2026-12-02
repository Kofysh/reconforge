//! Types réseau : blocs CIDR, IPv4 et IPv6.
//!
//! Ce module ne contient aucune politique d'autorisation — il se borne à
//! représenter correctement un bloc d'adresses. Les règles décidant de ce qui
//! peut être scanné vivent dans [`crate::scope`].

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Erreurs d'analyse d'un bloc CIDR.
///
/// Chaque variante correspond à une cause distincte : le message rendu à
/// l'utilisateur doit pouvoir lui dire quoi corriger, pas seulement que c'est
/// invalide.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CidrError {
    /// La chaîne est vide ou ne contient que des espaces.
    #[error("la notation CIDR est vide")]
    Empty,

    /// Plus d'une barre oblique : `10.0.0.0/8/16`.
    #[error("la notation CIDR contient plusieurs séparateurs '/'")]
    MultipleSeparators,

    /// La partie adresse n'est pas une adresse IP valide.
    #[error("adresse IP invalide : {input}")]
    InvalidAddress {
        /// Texte fourni pour la partie adresse.
        input: String,
    },

    /// La longueur de préfixe n'est pas un entier.
    #[error("longueur de préfixe invalide : {input}")]
    InvalidPrefix {
        /// Texte fourni pour la partie préfixe.
        input: String,
    },

    /// La longueur de préfixe dépasse le maximum de la famille d'adresses.
    #[error("longueur de préfixe hors limites : /{prefix_len}, le maximum est /{maximum}")]
    PrefixOutOfRange {
        /// Valeur fournie.
        prefix_len: u32,
        /// Maximum admis : 32 en IPv4, 128 en IPv6.
        maximum: u8,
    },

    /// Des bits hôte sont positionnés : `192.168.1.42/24`.
    ///
    /// Volontairement refusé plutôt que corrigé en silence. Accepter
    /// `192.168.1.42/24` en l'élargissant à `192.168.1.0/24` reviendrait à
    /// scanner 256 machines là où l'utilisateur en visait peut-être une seule.
    /// Sur un outil de scan, cette surprise est inacceptable : mieux vaut
    /// refuser et proposer les deux lectures possibles.
    #[error(
        "des bits hôte sont positionnés dans {input} : \
         utiliser {network}/{prefix_len} pour le réseau, \
         ou {address}/{host_prefix} pour cette seule machine"
    )]
    HostBitsSet {
        /// Texte d'origine.
        input: String,
        /// Adresse réseau correspondante.
        network: IpAddr,
        /// Adresse fournie.
        address: IpAddr,
        /// Longueur de préfixe fournie.
        prefix_len: u8,
        /// Préfixe désignant une machine unique : 32 ou 128.
        host_prefix: u8,
    },
}

/// Un bloc d'adresses IP en notation CIDR, sous forme canonique.
///
/// L'invariant du type est que `network` ne comporte aucun bit hôte
/// positionné : il est garanti par construction, [`IpCidr::new`] étant le seul
/// point d'entrée.
///
/// # Représentation unifiée
///
/// Les deux familles sont manipulées en arithmétique `u128` : une adresse IPv6
/// *est* un entier 128 bits, et une IPv4 s'y loge sans perte. Toutes les
/// opérations utiles — appartenance, inclusion, énumération — se ramènent donc
/// à des comparaisons et des masquages sur un seul type entier, au lieu de
/// deux implémentations parallèles à maintenir en parallèle.
///
/// La famille reste portée par `network`, et aucune opération ne compare deux
/// blocs de familles différentes : un bloc IPv4 ne contient jamais une adresse
/// IPv6, même si leurs représentations entières coïncidaient.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct IpCidr {
    network: IpAddr,
    prefix_len: u8,
}

impl IpCidr {
    /// Construit un bloc après vérification de la forme canonique.
    ///
    /// # Erreurs
    ///
    /// Renvoie [`CidrError::PrefixOutOfRange`] si `prefix_len` dépasse le
    /// maximum de la famille, et [`CidrError::HostBitsSet`] si `address`
    /// comporte des bits hôte.
    pub fn new(address: IpAddr, prefix_len: u8) -> Result<Self, CidrError> {
        let maximum = max_prefix(address);
        if prefix_len > maximum {
            return Err(CidrError::PrefixOutOfRange {
                prefix_len: u32::from(prefix_len),
                maximum,
            });
        }
        let masked = to_bits(address) & mask(prefix_len, maximum);
        let network = from_bits(masked, address.is_ipv6());
        if network != address {
            return Err(CidrError::HostBitsSet {
                input: format!("{address}/{prefix_len}"),
                network,
                address,
                prefix_len,
                host_prefix: maximum,
            });
        }
        Ok(Self {
            network,
            prefix_len,
        })
    }

    /// Construit le bloc correspondant à une adresse unique.
    #[must_use]
    pub fn single(address: IpAddr) -> Self {
        Self {
            network: address,
            prefix_len: max_prefix(address),
        }
    }

    /// Adresse réseau du bloc, c'est-à-dire sa première adresse.
    #[must_use]
    pub const fn network(self) -> IpAddr {
        self.network
    }

    /// Longueur de préfixe.
    #[must_use]
    pub const fn prefix_len(self) -> u8 {
        self.prefix_len
    }

    /// Indique si le bloc est en IPv4.
    #[must_use]
    pub const fn is_ipv4(self) -> bool {
        self.network.is_ipv4()
    }

    /// Indique si le bloc est en IPv6.
    #[must_use]
    pub const fn is_ipv6(self) -> bool {
        self.network.is_ipv6()
    }

    /// Première adresse du bloc, sous forme d'entier.
    #[must_use]
    pub const fn first_bits(self) -> u128 {
        to_bits(self.network)
    }

    /// Dernière adresse du bloc, sous forme d'entier.
    #[must_use]
    pub const fn last_bits(self) -> u128 {
        let maximum = max_prefix(self.network);
        self.first_bits() | !mask(self.prefix_len, maximum) & family_mask(maximum)
    }

    /// Dernière adresse du bloc.
    #[must_use]
    pub const fn last(self) -> IpAddr {
        from_bits(self.last_bits(), self.network.is_ipv6())
    }

    /// Nombre total d'adresses contenues dans le bloc.
    ///
    /// Saturé à `u128::MAX` : un `::/0` couvre 2¹²⁸ adresses, ce qui déborde
    /// d'un `u128` d'exactement une unité. Les plafonds du moteur étant très
    /// inférieurs, cette saturation ne fausse aucune décision — elle évite
    /// seulement un débordement.
    #[must_use]
    pub const fn address_count(self) -> u128 {
        match (self.last_bits() - self.first_bits()).checked_add(1) {
            Some(count) => count,
            None => u128::MAX,
        }
    }

    /// Indique si l'adresse appartient au bloc.
    ///
    /// Une adresse d'une autre famille n'appartient jamais au bloc, même si
    /// sa représentation entière coïncidait.
    #[must_use]
    pub const fn contains(self, address: IpAddr) -> bool {
        if address.is_ipv6() != self.network.is_ipv6() {
            return false;
        }
        let maximum = max_prefix(self.network);
        to_bits(address) & mask(self.prefix_len, maximum) == self.first_bits()
    }

    /// Indique si `other` est entièrement contenu dans ce bloc.
    ///
    /// Le recouvrement partiel ne suffit pas : c'est ce qui garantit qu'un
    /// périmètre autorisé n'approuve jamais une cible qui en déborde, même
    /// d'une seule adresse. Deux familles différentes ne se contiennent
    /// jamais.
    #[must_use]
    pub const fn contains_block(self, other: Self) -> bool {
        if other.network.is_ipv6() != self.network.is_ipv6() {
            return false;
        }
        other.first_bits() >= self.first_bits() && other.last_bits() <= self.last_bits()
    }

    /// Énumère paresseusement les adresses du bloc.
    ///
    /// L'itérateur est paresseux à dessein : matérialiser un `/8` dans un
    /// `Vec` représenterait 16 millions d'adresses, et un bloc IPv6 de taille
    /// usuelle dépasse toute mémoire concevable. Les plafonds du moteur
    /// bornent ce que l'on consomme, pas ce que l'on peut décrire.
    ///
    /// Toutes les adresses sont renvoyées, y compris l'adresse réseau et
    /// l'adresse de diffusion. Un scanner n'a pas à présumer qu'elles ne
    /// répondent pas : c'est précisément ce qu'il est chargé d'observer.
    pub fn addresses(self) -> impl Iterator<Item = IpAddr> + Clone {
        let v6 = self.network.is_ipv6();
        (self.first_bits()..=self.last_bits()).map(move |bits| from_bits(bits, v6))
    }
}

/// Longueur de préfixe maximale pour la famille d'une adresse.
const fn max_prefix(address: IpAddr) -> u8 {
    if address.is_ipv6() { 128 } else { 32 }
}

/// Masque ne retenant que les bits significatifs d'une famille.
const fn family_mask(maximum: u8) -> u128 {
    if maximum == 128 {
        u128::MAX
    } else {
        u32::MAX as u128
    }
}

/// Représentation entière d'une adresse.
const fn to_bits(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(v4) => v4.to_bits() as u128,
        IpAddr::V6(v6) => v6.to_bits(),
    }
}

/// Reconstruit une adresse depuis sa représentation entière.
const fn from_bits(bits: u128, v6: bool) -> IpAddr {
    if v6 {
        IpAddr::V6(Ipv6Addr::from_bits(bits))
    } else {
        IpAddr::V4(Ipv4Addr::from_bits(bits as u32))
    }
}

/// Masque réseau correspondant à une longueur de préfixe.
///
/// Le masque est calculé **dans la largeur de la famille**, et non dans celle
/// du `u128` qui la porte : une adresse IPv4 occupe les 32 bits de poids
/// faible, et décaler depuis le sommet des 128 bits produirait un masque nul.
///
/// Le cas `prefix_len == 0` est traité à part : en Rust, décaler un entier
/// d'un nombre de bits supérieur ou égal à sa largeur est un comportement non
/// défini, qui provoque une panique en mode debug. `u128::MAX << 128` n'est
/// donc pas une expression valide, contrairement à ce que l'intuition suggère.
const fn mask(prefix_len: u8, maximum: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        (family_mask(maximum) << (maximum - prefix_len)) & family_mask(maximum)
    }
}

impl FromStr for IpCidr {
    type Err = CidrError;

    /// Analyse une notation `a.b.c.d/n` ou `addresse-v6/n`, une adresse nue
    /// valant un bloc d'une seule machine.
    ///
    /// L'analyse d'adresse s'appuie sur celle de la bibliothèque standard, qui
    /// est stricte : elle refuse les formes octales, hexadécimales et
    /// abrégées que `inet_aton` accepte historiquement. C'est important ici,
    /// car `010.0.0.1` interprété en octal désignerait `8.0.0.1` — une
    /// ambiguïté exploitable pour contourner une liste d'autorisation.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        if s.is_empty() {
            return Err(CidrError::Empty);
        }
        let mut parts = s.split('/');
        let address_part = parts.next().unwrap_or_default();
        let prefix_part = parts.next();
        if parts.next().is_some() {
            return Err(CidrError::MultipleSeparators);
        }

        let address = IpAddr::from_str(address_part).map_err(|_| CidrError::InvalidAddress {
            input: address_part.to_owned(),
        })?;
        let maximum = max_prefix(address);

        let prefix_len = match prefix_part {
            None => maximum,
            Some(text) => text
                .parse::<u8>()
                .map_err(|_| CidrError::InvalidPrefix {
                    input: text.to_owned(),
                })
                .and_then(|value| {
                    if value > maximum {
                        Err(CidrError::PrefixOutOfRange {
                            prefix_len: u32::from(value),
                            maximum,
                        })
                    } else {
                        Ok(value)
                    }
                })?,
        };

        Self::new(address, prefix_len)
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

impl TryFrom<String> for IpCidr {
    type Error = CidrError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<IpCidr> for String {
    fn from(value: IpCidr) -> Self {
        value.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(s: &str) -> IpCidr {
        s.parse().unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    // -----------------------------------------------------------------------
    // Analyse
    // -----------------------------------------------------------------------

    #[test]
    fn parses_a_canonical_ipv4_block() {
        let block = cidr("192.168.1.0/24");
        assert!(block.is_ipv4());
        assert_eq!(block.network(), ip("192.168.1.0"));
        assert_eq!(block.prefix_len(), 24);
        assert_eq!(block.last(), ip("192.168.1.255"));
        assert_eq!(block.address_count(), 256);
    }

    #[test]
    fn parses_a_canonical_ipv6_block() {
        let block = cidr("2001:db8::/120");
        assert!(block.is_ipv6());
        assert_eq!(block.network(), ip("2001:db8::"));
        assert_eq!(block.prefix_len(), 120);
        assert_eq!(block.last(), ip("2001:db8::ff"));
        assert_eq!(block.address_count(), 256);
    }

    #[test]
    fn a_bare_address_is_a_single_host_block() {
        assert_eq!(cidr("10.0.0.7").prefix_len(), 32);
        assert_eq!(cidr("10.0.0.7").address_count(), 1);
        assert_eq!(cidr("2001:db8::1").prefix_len(), 128);
        assert_eq!(cidr("2001:db8::1").address_count(), 1);
    }

    /// Bug réel rencontré pendant le portage IPv6 : un masque calculé depuis le
    /// sommet des 128 bits donne zéro pour une IPv4, qui occupe les bits de
    /// poids faible. Ce test couvre les deux familles sur tous les préfixes.
    #[test]
    fn the_mask_is_computed_within_the_family_width() {
        for prefix in 1..=32_u8 {
            let block = IpCidr::new(ip("0.0.0.0"), prefix).unwrap();
            assert_eq!(
                block.address_count(),
                1_u128 << (32 - prefix),
                "IPv4 /{prefix}"
            );
        }
        for prefix in 1..=128_u8 {
            let block = IpCidr::new(ip("::"), prefix).unwrap();
            assert_eq!(
                block.address_count(),
                1_u128 << (128 - prefix),
                "IPv6 /{prefix}"
            );
        }
    }

    /// Une adresse d'hôte reste elle-même : c'est le cas que le bug de masque
    /// transformait en `0.0.0.0`.
    #[test]
    fn a_host_block_keeps_its_address() {
        assert_eq!(cidr("127.0.0.1/32").network(), ip("127.0.0.1"));
        assert_eq!(cidr("2001:db8::1/128").network(), ip("2001:db8::1"));
    }

    // -----------------------------------------------------------------------
    // Forme canonique
    // -----------------------------------------------------------------------

    /// Le refus des bits hôte est une décision de sûreté, pas une limitation.
    /// Le message doit proposer les deux lectures possibles.
    #[test]
    fn host_bits_are_rejected_with_both_readings_suggested() {
        let error = "192.168.1.42/24".parse::<IpCidr>().unwrap_err();
        match &error {
            CidrError::HostBitsSet {
                network,
                address,
                host_prefix,
                ..
            } => {
                assert_eq!(*network, ip("192.168.1.0"));
                assert_eq!(*address, ip("192.168.1.42"));
                assert_eq!(*host_prefix, 32);
            }
            other => panic!("variante inattendue : {other:?}"),
        }
        let rendered = error.to_string();
        assert!(rendered.contains("192.168.1.0/24"), "{rendered}");
        assert!(rendered.contains("192.168.1.42/32"), "{rendered}");
    }

    #[test]
    fn ipv6_host_bits_are_rejected_too() {
        let error = "2001:db8::1/64".parse::<IpCidr>().unwrap_err();
        assert!(
            matches!(
                error,
                CidrError::HostBitsSet {
                    host_prefix: 128,
                    ..
                }
            ),
            "obtenu {error:?}"
        );
        assert!(error.to_string().contains("2001:db8::/64"), "{error}");
    }

    // -----------------------------------------------------------------------
    // Bornes
    // -----------------------------------------------------------------------

    /// Cas limite : décaler un entier de sa propre largeur est un comportement
    /// non défini. Le masque d'un /0 doit valoir 0.
    #[test]
    fn the_zero_prefix_covers_the_whole_family() {
        let v4 = cidr("0.0.0.0/0");
        assert_eq!(v4.address_count(), 4_294_967_296);
        assert!(v4.contains(ip("255.255.255.255")));
        assert!(v4.contains(ip("8.8.8.8")));

        let v6 = cidr("::/0");
        assert_eq!(v6.address_count(), u128::MAX, "saturé, 2^128 déborde");
        assert!(v6.contains(ip("2001:db8::1")));
    }

    #[test]
    fn boundary_addresses_are_inside_and_neighbours_are_not() {
        let block = cidr("192.168.1.0/24");
        assert!(block.contains(ip("192.168.1.0")));
        assert!(block.contains(ip("192.168.1.255")));
        assert!(!block.contains(ip("192.168.0.255")));
        assert!(!block.contains(ip("192.168.2.0")));
    }

    #[test]
    fn address_counts_match_prefix_lengths() {
        for (text, expected) in [
            ("10.0.0.1/32", 1_u128),
            ("10.0.0.0/31", 2),
            ("10.0.0.0/24", 256),
            ("10.0.0.0/22", 1_024),
            ("10.0.0.0/8", 16_777_216),
            ("2001:db8::/128", 1),
            ("2001:db8::/112", 65_536),
            ("2001:db8::/64", 1_u128 << 64),
        ] {
            assert_eq!(cidr(text).address_count(), expected, "pour {text}");
        }
    }

    // -----------------------------------------------------------------------
    // Inclusion
    // -----------------------------------------------------------------------

    #[test]
    fn containment_requires_full_inclusion() {
        let scope = cidr("192.168.0.0/16");
        assert!(scope.contains_block(cidr("192.168.1.0/24")));
        assert!(scope.contains_block(cidr("192.168.0.0/16")));
        assert!(!scope.contains_block(cidr("192.167.255.255/32")));
        assert!(!scope.contains_block(cidr("192.169.0.0/24")));
        assert!(!scope.contains_block(cidr("192.0.0.0/8")));
    }

    #[test]
    fn ipv6_containment_follows_the_same_rule() {
        let scope = cidr("2001:db8::/32");
        assert!(scope.contains_block(cidr("2001:db8:1::/48")));
        assert!(!scope.contains_block(cidr("2001:db9::/48")));
        // Un bloc plus large ne tient pas dans un plus étroit.
        assert!(!scope.contains_block(cidr("2001::/16")));
    }

    /// Un périmètre d'une famille ne doit jamais autoriser l'autre, même si
    /// les représentations entières coïncidaient.
    #[test]
    fn families_never_contain_each_other() {
        let v4 = cidr("0.0.0.0/0");
        let v6 = cidr("::/0");
        assert!(!v4.contains(ip("::1")));
        assert!(!v6.contains(ip("127.0.0.1")));
        assert!(!v4.contains_block(cidr("2001:db8::/32")));
        assert!(!v6.contains_block(cidr("10.0.0.0/8")));
    }

    // -----------------------------------------------------------------------
    // Énumération
    // -----------------------------------------------------------------------

    #[test]
    fn enumeration_is_exhaustive_and_ordered() {
        assert_eq!(
            cidr("10.0.0.0/30").addresses().collect::<Vec<_>>(),
            vec![
                ip("10.0.0.0"),
                ip("10.0.0.1"),
                ip("10.0.0.2"),
                ip("10.0.0.3"),
            ]
        );
        assert_eq!(
            cidr("2001:db8::/126").addresses().collect::<Vec<_>>(),
            vec![
                ip("2001:db8::"),
                ip("2001:db8::1"),
                ip("2001:db8::2"),
                ip("2001:db8::3"),
            ]
        );
    }

    /// L'itérateur doit rester paresseux : prendre trois adresses d'un `::/0`
    /// doit être instantané, et non matérialiser 2¹²⁸ entrées.
    #[test]
    fn enumeration_is_lazy_even_on_the_whole_space() {
        assert_eq!(
            cidr("::/0").addresses().take(3).collect::<Vec<_>>(),
            vec![ip("::"), ip("::1"), ip("::2")]
        );
        assert_eq!(
            cidr("0.0.0.0/0").addresses().take(2).collect::<Vec<_>>(),
            vec![ip("0.0.0.0"), ip("0.0.0.1")]
        );
    }

    // -----------------------------------------------------------------------
    // Entrées invalides
    // -----------------------------------------------------------------------

    #[test]
    fn malformed_input_is_rejected_with_a_specific_cause() {
        use CidrError as E;
        /// Prédicat vérifiant qu'une erreur est de la variante attendue.
        type Check = fn(&E) -> bool;
        let cases: Vec<(&str, Check)> = vec![
            ("", |e| matches!(e, E::Empty)),
            ("   ", |e| matches!(e, E::Empty)),
            ("10.0.0.0/8/16", |e| matches!(e, E::MultipleSeparators)),
            ("192.168.1.300/24", |e| {
                matches!(e, E::InvalidAddress { .. })
            }),
            ("pas-une-ip/24", |e| matches!(e, E::InvalidAddress { .. })),
            ("2001:zzzz::/64", |e| matches!(e, E::InvalidAddress { .. })),
            ("192.168.1.0/", |e| matches!(e, E::InvalidPrefix { .. })),
            ("192.168.1.0/abc", |e| matches!(e, E::InvalidPrefix { .. })),
            ("192.168.1.0/33", |e| {
                matches!(e, E::PrefixOutOfRange { .. })
            }),
            ("2001:db8::/129", |e| {
                matches!(e, E::PrefixOutOfRange { .. })
            }),
        ];
        for (input, expected) in cases {
            let error = input.parse::<IpCidr>().unwrap_err();
            assert!(expected(&error), "pour {input:?} : {error:?}");
        }
    }

    /// Le maximum annoncé doit correspondre à la famille, sinon le message
    /// d'erreur induit l'utilisateur en erreur.
    #[test]
    fn the_prefix_limit_reported_matches_the_family() {
        match "192.168.1.0/33".parse::<IpCidr>().unwrap_err() {
            CidrError::PrefixOutOfRange { maximum, .. } => assert_eq!(maximum, 32),
            other => panic!("obtenu {other:?}"),
        }
        match "2001:db8::/129".parse::<IpCidr>().unwrap_err() {
            CidrError::PrefixOutOfRange { maximum, .. } => assert_eq!(maximum, 128),
            other => panic!("obtenu {other:?}"),
        }
    }

    /// Les formes octales et abrégées doivent être refusées : `010.0.0.1`
    /// vaudrait `8.0.0.1` avec `inet_aton`, ce qui permettrait de contourner
    /// une liste d'autorisation.
    #[test]
    fn legacy_address_forms_are_rejected() {
        for input in ["010.0.0.1", "10.1", "0x0a.0.0.1", "10.0.0.01."] {
            assert!(
                input.parse::<IpCidr>().is_err(),
                "{input} aurait dû être refusé"
            );
        }
    }

    #[test]
    fn surrounding_whitespace_is_tolerated() {
        assert_eq!(cidr("  192.168.1.0/24  "), cidr("192.168.1.0/24"));
        assert_eq!(cidr("  2001:db8::/32  "), cidr("2001:db8::/32"));
    }

    // -----------------------------------------------------------------------
    // Sérialisation
    // -----------------------------------------------------------------------

    #[test]
    fn display_round_trips_through_parsing() {
        for text in [
            "0.0.0.0/0",
            "10.0.0.0/8",
            "192.168.1.0/24",
            "10.0.0.7/32",
            "::/0",
            "2001:db8::/32",
            "2001:db8::1/128",
        ] {
            assert_eq!(cidr(text).to_string(), text);
            assert_eq!(cidr(&cidr(text).to_string()), cidr(text));
        }
    }

    #[test]
    fn serde_uses_the_textual_form() {
        for text in ["192.168.50.0/24", "2001:db8::/48"] {
            let block = cidr(text);
            let json = serde_json::to_string(&block).unwrap();
            assert_eq!(json, format!("\"{text}\""));
            assert_eq!(serde_json::from_str::<IpCidr>(&json).unwrap(), block);
        }
    }

    #[test]
    fn serde_rejects_a_non_canonical_block() {
        assert!(serde_json::from_str::<IpCidr>("\"192.168.1.42/24\"").is_err());
        assert!(serde_json::from_str::<IpCidr>("\"2001:db8::1/64\"").is_err());
    }
}
