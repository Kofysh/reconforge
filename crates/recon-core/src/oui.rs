//! Identification du constructeur à partir d'une adresse MAC.
//!
//! Les trois premiers octets d'une adresse MAC forment un identifiant
//! d'organisation (OUI), attribué par l'IEEE. Il suffit à nommer le
//! constructeur de l'interface réseau.
//!
//! # Une table volontairement partielle
//!
//! Le registre complet de l'IEEE compte plus de trente mille entrées et pèse
//! plusieurs mégaoctets. L'embarquer gonflerait l'exécutable pour un gain
//! marginal sur un laboratoire ; le télécharger exigerait un accès réseau au
//! moment de la compilation, ce que le Dockerfile ne doit pas supposer.
//!
//! Cette table retient donc les constructeurs les plus courants, dont les
//! hyperviseurs et les équipements réseau que l'on rencontre en laboratoire.
//! Un OUI absent n'est pas une erreur : il n'est simplement pas identifié, et
//! l'adresse MAC reste affichée telle quelle.

/// Constructeur associé à un préfixe OUI.
///
/// Le préfixe est attendu en hexadécimal majuscule sans séparateur, par
/// exemple `005056`.
#[must_use]
pub fn vendor_for_oui(prefix: &str) -> Option<&'static str> {
    let normalised = prefix.to_ascii_uppercase();
    OUI_TABLE
        .iter()
        .find(|(oui, _)| *oui == normalised)
        .map(|(_, vendor)| *vendor)
}

/// Constructeur associé à une adresse MAC complète.
///
/// Accepte les séparateurs usuels — deux-points, tirets — et les ignore.
#[must_use]
pub fn vendor_for_mac(mac: &str) -> Option<&'static str> {
    let digits: String = mac
        .chars()
        .filter(char::is_ascii_hexdigit)
        .take(6)
        .collect();
    if digits.len() < 6 {
        return None;
    }
    vendor_for_oui(&digits)
}

/// Préfixes OUI reconnus, et leur constructeur.
///
/// Sous-ensemble du registre de l'IEEE, limité aux constructeurs courants.
const OUI_TABLE: &[(&str, &str)] = &[
    // Virtualisation — les plus utiles en laboratoire.
    ("000569", "VMware"),
    ("000C29", "VMware"),
    ("001C14", "VMware"),
    ("005056", "VMware"),
    ("00163E", "Xen"),
    ("001C42", "Parallels"),
    ("0003FF", "Microsoft Hyper-V"),
    ("00155D", "Microsoft Hyper-V"),
    ("525400", "QEMU/KVM"),
    ("0A0027", "VirtualBox"),
    ("080027", "VirtualBox"),
    ("BC2411", "Proxmox"),
    ("0242AC", "Docker"),
    // Équipements réseau.
    ("000142", "Cisco"),
    ("00000C", "Cisco"),
    ("001A2F", "Cisco"),
    ("00E04C", "Realtek"),
    ("001B21", "Intel"),
    ("001E67", "Intel"),
    ("00A0C9", "Intel"),
    ("3C970E", "Intel"),
    ("001018", "Broadcom"),
    ("000AF7", "Broadcom"),
    ("B827EB", "Raspberry Pi"),
    ("DCA632", "Raspberry Pi"),
    ("E45F01", "Raspberry Pi"),
    ("2CCF67", "Raspberry Pi"),
    ("000D93", "Apple"),
    ("001451", "Apple"),
    ("A45E60", "Apple"),
    ("F0189E", "Apple"),
    ("001D7E", "Cisco-Linksys"),
    ("0018F3", "ASUSTek"),
    ("1C872C", "ASUSTek"),
    ("00095B", "Netgear"),
    ("2C3033", "Netgear"),
    ("001195", "D-Link"),
    ("1CBDB9", "D-Link"),
    ("0019E0", "TP-Link"),
    ("5C899A", "TP-Link"),
    ("F4F26D", "TP-Link"),
    ("002722", "Ubiquiti"),
    ("245A4C", "Ubiquiti"),
    ("788A20", "Ubiquiti"),
    ("744401", "MikroTik"),
    ("4C5E0C", "MikroTik"),
    ("64D154", "MikroTik"),
    ("000E8F", "Sercomm"),
    ("00037F", "Atheros"),
    ("0050F2", "Microsoft"),
    ("001A11", "Google"),
    ("3C5AB4", "Google"),
    ("F4F5D8", "Google"),
    ("001DD8", "Microsoft"),
    ("00059A", "Cisco"),
    ("0004F2", "Polycom"),
    ("000874", "Dell"),
    ("00188B", "Dell"),
    ("B8CA3A", "Dell"),
    ("001560", "HP"),
    ("0017A4", "HP"),
    ("3464A9", "HP"),
    ("001A4B", "HP"),
    ("002481", "HP"),
    ("000255", "IBM"),
    ("00096B", "IBM"),
    ("001A64", "IBM"),
    ("002128", "Lenovo"),
    ("5CF9DD", "Lenovo"),
    ("00E018", "Asustek"),
    ("001CC0", "Intel"),
    ("0021CC", "Foxconn"),
    ("002376", "HTC"),
    ("002454", "Synology"),
    ("0011D8", "Asustek"),
    ("001132", "Synology"),
    ("0008A1", "QNAP"),
    ("245EBE", "QNAP"),
    ("00D861", "Micro-Star"),
    ("4CCC6A", "Micro-Star"),
    ("001E8C", "Asustek"),
    ("001377", "Samsung"),
    ("0012FB", "Samsung"),
    ("5CF6DC", "Samsung"),
    ("0023AE", "Sony"),
    ("001DBA", "Sony"),
    ("0004AC", "IBM"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_known_prefix_resolves_to_its_vendor() {
        assert_eq!(vendor_for_oui("005056"), Some("VMware"));
        assert_eq!(vendor_for_oui("525400"), Some("QEMU/KVM"));
        assert_eq!(vendor_for_oui("B827EB"), Some("Raspberry Pi"));
    }

    #[test]
    fn the_lookup_ignores_letter_case() {
        assert_eq!(vendor_for_oui("005056"), vendor_for_oui("005056"));
        assert_eq!(vendor_for_oui("b827eb"), Some("Raspberry Pi"));
    }

    /// Les séparateurs usuels doivent être acceptés indifféremment.
    #[test]
    fn full_addresses_are_accepted_with_any_separator() {
        for mac in [
            "00:50:56:c0:00:08",
            "00-50-56-C0-00-08",
            "005056c00008",
            "0050.56c0.0008",
        ] {
            assert_eq!(vendor_for_mac(mac), Some("VMware"), "pour {mac}");
        }
    }

    /// Un OUI absent de la table n'est pas une erreur : il n'est simplement
    /// pas identifié, et l'adresse reste affichée telle quelle.
    #[test]
    fn an_unknown_prefix_resolves_to_nothing() {
        assert_eq!(vendor_for_oui("FFFFFF"), None);
        assert_eq!(vendor_for_mac("ff:ff:ff:ff:ff:ff"), None);
    }

    #[test]
    fn a_malformed_address_resolves_to_nothing() {
        assert_eq!(vendor_for_mac(""), None);
        assert_eq!(vendor_for_mac("00:50"), None);
        assert_eq!(vendor_for_mac("pas-une-adresse"), None);
    }

    /// La table ne doit pas contenir de doublon : une même adresse ne peut
    /// avoir deux constructeurs.
    #[test]
    fn the_table_has_no_duplicate_prefix() {
        let mut seen: Vec<&str> = OUI_TABLE.iter().map(|(oui, _)| *oui).collect();
        seen.sort_unstable();
        let before = seen.len();
        seen.dedup();
        assert_eq!(before, seen.len(), "un préfixe apparaît deux fois");
    }

    /// Tous les préfixes doivent être écrits sous la même forme, sans quoi la
    /// recherche échouerait silencieusement.
    #[test]
    fn every_prefix_is_six_uppercase_hex_digits() {
        for (oui, vendor) in OUI_TABLE {
            assert_eq!(oui.len(), 6, "{oui} ({vendor})");
            assert!(
                oui.chars()
                    .all(|c| c.is_ascii_digit() || c.is_ascii_uppercase()),
                "{oui} ({vendor}) doit être en majuscules"
            );
            assert!(oui.chars().all(|c| c.is_ascii_hexdigit()), "{oui}");
        }
    }
}
