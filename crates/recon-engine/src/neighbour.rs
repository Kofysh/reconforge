//! Lecture du cache de voisinage du noyau.
//!
//! # Pourquoi lire un fichier plutôt que sonder le réseau
//!
//! Un scan TCP connect ne voit jamais la couche 2 : l'adresse MAC n'apparaît
//! dans aucune donnée exposée par un socket TCP. L'obtenir par une requête ARP
//! exigerait `CAP_NET_RAW`, que ReconForge se refuse à demander pour son
//! fonctionnement normal.
//!
//! Le noyau, lui, tient déjà cette correspondance : il l'a remplie en
//! contactant la machine. La lire dans `/proc/net/arp` ne coûte rien, n'exige
//! aucun privilège, et n'émet aucun paquet supplémentaire.
//!
//! # Ce que cela implique
//!
//! * Seules les machines du **même segment de niveau 2** y figurent. Au-delà
//!   d'un routeur, le cache ne contient que l'adresse du routeur.
//! * Seules les machines **récemment contactées** y figurent, le cache ayant
//!   une durée de vie.
//! * `/proc/net/arp` ne couvre qu'IPv4. Le voisinage IPv6 exige une requête
//!   netlink, qui n'est pas implémentée.
//!
//! Dans les faits, l'adresse MAC est donc le plus souvent absente, et c'est
//! normal. Son absence n'est jamais rapportée comme une erreur.

use std::collections::HashMap;
use std::net::IpAddr;

/// Chemin du cache de voisinage IPv4 exposé par le noyau Linux.
const ARP_TABLE: &str = "/proc/net/arp";

/// Lit le cache de voisinage et en tire les correspondances adresse → MAC.
///
/// Renvoie une table vide si le fichier est absent — sur un système qui ne
/// l'expose pas, par exemple — ou illisible. Ce n'est pas une erreur.
pub(crate) fn read_cache() -> HashMap<IpAddr, String> {
    std::fs::read_to_string(ARP_TABLE)
        .map(|contents| parse_cache(&contents))
        .unwrap_or_default()
}

/// Analyse le contenu de `/proc/net/arp`.
///
/// Le format comporte une ligne d'en-tête, puis une ligne par voisin :
///
/// ```text
/// IP address       HW type     Flags       HW address            Mask     Device
/// 192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0
/// ```
///
/// Le drapeau `0x2` signale une entrée complète. Les entrées incomplètes
/// portent une adresse nulle et sont ignorées : une correspondance inconnue
/// vaut mieux qu'une correspondance fausse.
fn parse_cache(contents: &str) -> HashMap<IpAddr, String> {
    contents
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let address: IpAddr = fields.next()?.parse().ok()?;
            let _hw_type = fields.next()?;
            let flags = fields.next()?;
            let mac = fields.next()?;

            // Entrée incomplète : le noyau n'a pas encore de réponse.
            if flags == "0x0" || mac == "00:00:00:00:00:00" {
                return None;
            }
            if !is_plausible_mac(mac) {
                return None;
            }
            Some((address, mac.to_ascii_lowercase()))
        })
        .collect()
}

/// Vérifie qu'une chaîne a bien la forme d'une adresse MAC.
fn is_plausible_mac(candidate: &str) -> bool {
    let groups: Vec<&str> = candidate.split(':').collect();
    groups.len() == 6
        && groups
            .iter()
            .all(|group| group.len() == 2 && group.chars().all(|c| c.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "IP address       HW type     Flags       HW address            Mask     Device\n\
192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0\n\
192.168.1.42     0x1         0x2         00:50:56:c0:00:08     *        eth0\n\
192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        eth0\n";

    #[test]
    fn complete_entries_are_read() {
        let cache = parse_cache(SAMPLE);
        assert_eq!(
            cache.get(&"192.168.1.1".parse::<IpAddr>().unwrap()),
            Some(&"aa:bb:cc:dd:ee:ff".to_owned())
        );
        assert_eq!(
            cache.get(&"192.168.1.42".parse::<IpAddr>().unwrap()),
            Some(&"00:50:56:c0:00:08".to_owned())
        );
    }

    /// Une entrée incomplète ne porte aucune information : l'enregistrer
    /// reviendrait à inventer une correspondance.
    #[test]
    fn incomplete_entries_are_ignored() {
        let cache = parse_cache(SAMPLE);
        assert!(!cache.contains_key(&"192.168.1.99".parse::<IpAddr>().unwrap()));
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn the_header_line_is_skipped() {
        assert!(parse_cache("IP address       HW type     Flags\n").is_empty());
    }

    #[test]
    fn malformed_lines_are_ignored() {
        let cache = parse_cache(
            "en-tete\n\
             pas-une-ip      0x1    0x2    aa:bb:cc:dd:ee:ff   *   eth0\n\
             192.168.1.5     0x1    0x2    pas-une-mac         *   eth0\n\
             192.168.1.6     0x1\n",
        );
        assert!(cache.is_empty(), "obtenu {cache:?}");
    }

    #[test]
    fn an_absent_file_yields_an_empty_cache() {
        // `read_cache` lit le vrai fichier du système : il peut exister ou
        // non, mais ne doit jamais faire échouer l'appel.
        let _ = read_cache();
    }

    #[test]
    fn mac_plausibility_is_checked() {
        assert!(is_plausible_mac("aa:bb:cc:dd:ee:ff"));
        assert!(!is_plausible_mac("aa:bb:cc:dd:ee"));
        assert!(!is_plausible_mac("aa-bb-cc-dd-ee-ff"));
        assert!(!is_plausible_mac("zz:bb:cc:dd:ee:ff"));
    }
}
