//! Identification du système d'exploitation à partir d'un texte observé.
//!
//! ReconForge ne dispose pas des sockets bruts qu'exigerait une empreinte de
//! pile TCP (TTL initial, fenêtre, options). Il ne devine donc pas un système
//! à partir d'un numéro de port. La seule source admise est un texte que la
//! machine a elle-même envoyé : une bannière, un extrait de certificat.

/// Système reconnu dans un texte observé.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsHint {
    /// Famille stable : `linux`, `windows`, `bsd` ou `appliance`.
    pub family: &'static str,
    /// Nom lisible, par exemple `Ubuntu`.
    pub detail: &'static str,
}

/// Cherche un système dans un texte observé.
///
/// L'ordre des règles va du plus spécifique au plus général : « Ubuntu »
/// l'emporte sur « Linux ». Un logiciel portable, comme OpenSSH sans nom de
/// distribution, ne produit rien : il tourne partout.
#[must_use]
pub fn hint_from_text(text: &str) -> Option<OsHint> {
    let lower = text.to_ascii_lowercase();
    const RULES: &[(&str, &str, &str)] = &[
        ("raspbian", "linux", "Raspberry Pi OS"),
        ("ubuntu", "linux", "Ubuntu"),
        ("debian", "linux", "Debian"),
        ("centos", "linux", "CentOS"),
        ("fedora", "linux", "Fedora"),
        ("alpine", "linux", "Alpine"),
        ("red hat", "linux", "Red Hat"),
        ("rhel", "linux", "Red Hat"),
        ("freebsd", "bsd", "FreeBSD"),
        ("openbsd", "bsd", "OpenBSD"),
        ("netbsd", "bsd", "NetBSD"),
        ("darwin", "bsd", "macOS"),
        ("mikrotik", "appliance", "MikroTik"),
        ("cisco", "appliance", "Cisco"),
        ("juniper", "appliance", "Juniper"),
        ("win32", "windows", "Windows"),
        ("microsoft", "windows", "Windows"),
        ("windows", "windows", "Windows"),
        ("gnu/linux", "linux", "Linux"),
        ("linux", "linux", "Linux"),
    ];

    RULES.iter().find_map(|(needle, family, detail)| {
        lower.contains(needle).then_some(OsHint { family, detail })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_distro_named_in_a_banner_is_identified() {
        let hint = hint_from_text("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6").unwrap();
        assert_eq!(hint.family, "linux");
        assert_eq!(hint.detail, "Ubuntu");
    }

    #[test]
    fn openssh_alone_does_not_imply_an_operating_system() {
        assert!(hint_from_text("SSH-2.0-OpenSSH_9.6p1").is_none());
    }

    #[test]
    fn a_port_number_is_not_a_hint() {
        assert!(hint_from_text("22").is_none());
        assert!(hint_from_text("smb").is_none());
    }

    #[test]
    fn microsoft_in_a_banner_means_windows() {
        let hint = hint_from_text("220 Microsoft FTP Service").unwrap();
        assert_eq!(hint.family, "windows");
    }

    #[test]
    fn the_more_specific_name_wins() {
        let hint = hint_from_text("Debian GNU/Linux").unwrap();
        assert_eq!(hint.detail, "Debian");
    }
}
