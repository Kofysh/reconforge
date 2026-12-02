//! Services associés aux ports, et preuves de leur identification.

use serde::{Deserialize, Serialize};

use crate::model::{ServiceConfidence, ServiceSource};

/// Service usuellement associé à un numéro de port.
///
/// Cette table exprime une **convention**, pas une observation. Le port 22 est
/// habituellement SSH ; rien n'empêche autre chose d'y écouter. Tout résultat
/// qui en découle porte donc [`ServiceConfidence::Assumed`].
///
/// Elle vit dans le domaine et non dans l'interface : le moteur et le client
/// doivent nommer un service de la même façon, et une table dupliquée finirait
/// par diverger.
#[must_use]
pub fn well_known_service(port: u16) -> Option<&'static str> {
    Some(match port {
        20 | 21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 | 465 | 587 => "smtp",
        53 => "dns",
        67 | 68 => "dhcp",
        69 => "tftp",
        80 | 8080 | 8000 | 8008 | 8081 | 8088 => "http",
        110 | 995 => "pop3",
        111 => "rpcbind",
        123 => "ntp",
        135 => "msrpc",
        137..=139 => "netbios",
        143 | 993 => "imap",
        161 | 162 => "snmp",
        179 => "bgp",
        389 | 636 => "ldap",
        443 | 8443 => "https",
        445 => "smb",
        514 => "syslog",
        515 => "lpd",
        548 => "afp",
        554 => "rtsp",
        631 => "ipp",
        873 => "rsync",
        990 => "ftps",
        1194 => "openvpn",
        1433 => "mssql",
        1521 => "oracle",
        1723 => "pptp",
        1900 => "ssdp",
        2049 => "nfs",
        2375 | 2376 => "docker",
        3000 => "http-alt",
        3128 => "http-proxy",
        3306 => "mysql",
        3389 => "rdp",
        4444 => "metasploit",
        5432 => "postgresql",
        5060 | 5061 => "sip",
        5601 => "kibana",
        5666 => "nrpe",
        5672 => "amqp",
        5900..=5905 => "vnc",
        5984 => "couchdb",
        6000..=6005 => "x11",
        6379 => "redis",
        6667 => "irc",
        7001 => "weblogic",
        9000 => "http-alt",
        9090 => "prometheus",
        9200 | 9300 => "elasticsearch",
        10000 => "webmin",
        11211 => "memcached",
        27017 | 27018 => "mongodb",
        _ => return None,
    })
}

/// Indique si un port est habituellement servi en TLS.
///
/// Sert à décider s'il vaut la peine de tenter une poignée de main TLS pour
/// inspecter le certificat. Une convention, là encore.
#[must_use]
pub const fn is_likely_tls(port: u16) -> bool {
    matches!(
        port,
        443 | 465 | 636 | 989 | 990 | 993 | 995 | 8443 | 9443 | 5061
    )
}

/// Ce que l'on a pu établir au sujet d'un service.
///
/// Le champ [`ServiceEvidence::source`] porte la distinction essentielle entre
/// un service **supposé** d'après un numéro de port et un service **observé**
/// à partir de données que le service a lui-même envoyées.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceEvidence {
    /// D'où vient l'information.
    pub source: ServiceSource,
    /// Nom du service, par exemple `ssh` ou `http`.
    pub name: String,
    /// Logiciel identifié, lorsqu'il est lisible.
    pub product: Option<String>,
    /// Version identifiée, lorsqu'elle est lisible.
    pub version: Option<String>,
    /// Extrait de ce que le service a envoyé, tronqué.
    ///
    /// Peut contenir une version révélant une vulnérabilité : c'est une
    /// donnée sensible, à traiter comme telle.
    pub raw_excerpt: Option<String>,
}

impl ServiceEvidence {
    /// Construit une déduction fondée sur le seul numéro de port.
    #[must_use]
    pub fn from_port(port: u16) -> Option<Self> {
        well_known_service(port).map(|name| Self {
            source: ServiceSource::PortGuess,
            name: name.to_owned(),
            product: None,
            version: None,
            raw_excerpt: None,
        })
    }

    /// Confiance impliquée par la source.
    ///
    /// Dérivée et non stockée : une déduction ne peut jamais être `Observed`,
    /// et une preuve lue sur le réseau n'est jamais `Assumed`.
    #[must_use]
    pub const fn confidence(&self) -> ServiceConfidence {
        self.source.confidence()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_ports_resolve_to_their_usual_service() {
        assert_eq!(well_known_service(22), Some("ssh"));
        assert_eq!(well_known_service(443), Some("https"));
        assert_eq!(well_known_service(5432), Some("postgresql"));
        assert_eq!(well_known_service(5901), Some("vnc"), "plage 5900-5905");
    }

    #[test]
    fn an_unknown_port_resolves_to_nothing() {
        assert_eq!(well_known_service(9411), None);
        assert_eq!(well_known_service(0), None);
    }

    /// Point central : une déduction depuis un numéro de port n'est jamais
    /// présentée comme une observation.
    #[test]
    fn a_port_guess_is_always_assumed() {
        let evidence = ServiceEvidence::from_port(22).unwrap();
        assert_eq!(evidence.source, ServiceSource::PortGuess);
        assert_eq!(evidence.confidence(), ServiceConfidence::Assumed);
        assert_eq!(evidence.name, "ssh");
        assert!(evidence.product.is_none(), "aucun logiciel n'est identifié");
        assert!(evidence.version.is_none());
    }

    #[test]
    fn an_unknown_port_yields_no_guess() {
        assert!(ServiceEvidence::from_port(9411).is_none());
    }

    #[test]
    fn tls_ports_are_recognised() {
        assert!(is_likely_tls(443));
        assert!(is_likely_tls(8443));
        assert!(is_likely_tls(993));
        assert!(!is_likely_tls(80));
        assert!(!is_likely_tls(22));
    }
}
