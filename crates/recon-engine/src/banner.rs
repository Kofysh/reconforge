//! Lecture et analyse des bannières de service.
//!
//! # Lecture strictement passive
//!
//! ReconForge n'émet **aucune charge utile**. Il se contente d'écouter ce que
//! le service annonce de lui-même après l'établissement de la connexion. Les
//! protocoles où le serveur parle en premier — SSH, SMTP, FTP, POP3, IMAP,
//! MySQL — se livrent ainsi ; ceux où le client parle en premier, comme HTTP,
//! ne diront rien, et c'est voulu.
//!
//! Envoyer une requête applicative pour faire parler un service relèverait de
//! l'identification approfondie, que le cahier des charges classe en
//! fonctionnalité avancée et que ReconForge ne pratique pas.
//!
//! # Bornes
//!
//! La lecture est plafonnée en octets et en durée. Sans cela, un service
//! bavard ou volontairement malveillant pourrait retenir une sonde
//! indéfiniment, ou remplir la mémoire.

use recon_core::{ServiceEvidence, ServiceSource};

/// Nombre maximal d'octets lus sur une bannière.
pub(crate) const MAX_BANNER_BYTES: usize = 512;

/// Longueur maximale de l'extrait conservé.
const MAX_EXCERPT_CHARS: usize = 200;

/// Analyse une bannière et en tire ce qui est réellement lisible.
///
/// Renvoie `None` si rien n'a été reçu. Si des octets sont arrivés sans
/// pouvoir être identifiés, le service est nommé `unknown` : quelque chose a
/// bien parlé — c'est une observation — mais prétendre savoir quoi serait une
/// invention.
pub(crate) fn parse(raw: &[u8]) -> Option<ServiceEvidence> {
    if raw.is_empty() {
        return None;
    }
    if let Some(evidence) = parse_mysql(raw) {
        return Some(evidence);
    }

    let text = String::from_utf8_lossy(raw);
    let line = text.lines().next().unwrap_or_default().trim_end();
    let excerpt = excerpt_of(raw);

    let parsed = parse_ssh(line)
        .or_else(|| parse_smtp(line))
        .or_else(|| parse_ftp(line))
        .or_else(|| parse_pop3(line))
        .or_else(|| parse_imap(line));

    Some(match parsed {
        Some((name, product, version)) => ServiceEvidence {
            source: ServiceSource::Banner,
            name: name.to_owned(),
            product,
            version,
            raw_excerpt: Some(excerpt),
        },
        None => ServiceEvidence {
            source: ServiceSource::Banner,
            name: "unknown".to_owned(),
            product: None,
            version: None,
            raw_excerpt: Some(excerpt),
        },
    })
}

/// Extrait lisible de la bannière, tronqué et débarrassé des caractères de
/// contrôle.
///
/// Les octets bruts peuvent contenir n'importe quoi : les journaliser ou les
/// afficher tels quels exposerait à des séquences d'échappement de terminal.
fn excerpt_of(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw)
        .chars()
        .map(|c| if c.is_control() && c != '\t' { ' ' } else { c })
        .take(MAX_EXCERPT_CHARS)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// `SSH-2.0-OpenSSH_9.2p1 Debian-2`
fn parse_ssh(line: &str) -> Option<(&'static str, Option<String>, Option<String>)> {
    let rest = line.strip_prefix("SSH-")?;
    // Après la version du protocole vient le logiciel, séparé par un tiret.
    let software = rest.split_once('-').map(|(_, s)| s).unwrap_or_default();
    let token = software.split_whitespace().next().unwrap_or_default();
    let (product, version) = match token.split_once('_') {
        Some((product, version)) if !product.is_empty() => {
            (Some(product.to_owned()), Some(version.to_owned()))
        }
        _ if !token.is_empty() => (Some(token.to_owned()), None),
        _ => (None, None),
    };
    Some(("ssh", product, version))
}

/// `220 mail.example.com ESMTP Postfix (Debian/GNU)`
fn parse_smtp(line: &str) -> Option<(&'static str, Option<String>, Option<String>)> {
    if !line.starts_with("220 ") && !line.starts_with("220-") {
        return None;
    }
    if !line.to_ascii_uppercase().contains("SMTP") {
        return None;
    }
    let product = [
        "Postfix",
        "Exim",
        "Sendmail",
        "Microsoft ESMTP",
        "OpenSMTPD",
    ]
    .into_iter()
    .find(|candidate| line.contains(candidate))
    .map(str::to_owned);
    Some(("smtp", product, None))
}

/// `220 (vsFTPd 3.0.5)` ou `220 ProFTPD Server ready`
fn parse_ftp(line: &str) -> Option<(&'static str, Option<String>, Option<String>)> {
    if !line.starts_with("220") {
        return None;
    }
    let known = ["vsFTPd", "ProFTPD", "Pure-FTPd", "FileZilla", "FTP"];
    let product = known
        .into_iter()
        .find(|candidate| line.contains(candidate))
        .map(str::to_owned)?;
    // La version suit souvent le nom du logiciel.
    let version = line
        .split_whitespace()
        .skip_while(|word| !word.contains(product.as_str()))
        .nth(1)
        .map(|word| {
            word.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.')
                .to_owned()
        })
        .filter(|v| v.chars().next().is_some_and(|c| c.is_ascii_digit()));
    Some(("ftp", Some(product), version))
}

/// `+OK Dovecot ready.`
fn parse_pop3(line: &str) -> Option<(&'static str, Option<String>, Option<String>)> {
    if !line.starts_with("+OK") {
        return None;
    }
    let product = ["Dovecot", "Courier", "Qpopper"]
        .into_iter()
        .find(|candidate| line.contains(candidate))
        .map(str::to_owned);
    Some(("pop3", product, None))
}

/// `* OK [CAPABILITY ...] Dovecot ready.`
fn parse_imap(line: &str) -> Option<(&'static str, Option<String>, Option<String>)> {
    if !line.starts_with("* OK") && !line.starts_with("* PREAUTH") {
        return None;
    }
    let product = ["Dovecot", "Courier", "Cyrus"]
        .into_iter()
        .find(|candidate| line.contains(candidate))
        .map(str::to_owned);
    Some(("imap", product, None))
}

/// Poignée de main initiale de MySQL ou MariaDB.
///
/// Le format est binaire : trois octets de longueur, un numéro de séquence, un
/// octet de version de protocole — 10 en pratique — puis la version du serveur
/// en chaîne terminée par un octet nul.
fn parse_mysql(raw: &[u8]) -> Option<ServiceEvidence> {
    // En-tête de 4 octets, puis la version de protocole.
    if raw.len() < 6 || raw[4] != 10 {
        return None;
    }
    let version_bytes: Vec<u8> = raw[5..].iter().copied().take_while(|b| *b != 0).collect();
    if version_bytes.is_empty() || !version_bytes.iter().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    let version = String::from_utf8_lossy(&version_bytes).into_owned();
    let product = if version.to_ascii_lowercase().contains("mariadb") {
        "MariaDB"
    } else {
        "MySQL"
    };
    Some(ServiceEvidence {
        source: ServiceSource::Banner,
        name: "mysql".to_owned(),
        product: Some(product.to_owned()),
        version: Some(version.clone()),
        raw_excerpt: Some(version),
    })
}

#[cfg(test)]
mod tests {
    use recon_core::ServiceConfidence;

    use super::*;

    #[test]
    fn nothing_received_yields_nothing() {
        assert!(parse(b"").is_none());
    }

    /// Toute bannière lue est une observation, jamais une supposition.
    #[test]
    fn every_banner_is_reported_as_observed() {
        for raw in [
            &b"SSH-2.0-OpenSSH_9.2p1 Debian-2\r\n"[..],
            b"220 (vsFTPd 3.0.5)\r\n",
            b"octets sans signification",
        ] {
            let evidence = parse(raw).unwrap();
            assert_eq!(evidence.source, ServiceSource::Banner);
            assert_eq!(evidence.confidence(), ServiceConfidence::Observed);
        }
    }

    #[test]
    fn ssh_yields_product_and_version() {
        let evidence = parse(b"SSH-2.0-OpenSSH_9.2p1 Debian-2\r\n").unwrap();
        assert_eq!(evidence.name, "ssh");
        assert_eq!(evidence.product.as_deref(), Some("OpenSSH"));
        assert_eq!(evidence.version.as_deref(), Some("9.2p1"));
    }

    #[test]
    fn ssh_without_underscore_still_yields_a_product() {
        let evidence = parse(b"SSH-2.0-dropbear\r\n").unwrap();
        assert_eq!(evidence.name, "ssh");
        assert_eq!(evidence.product.as_deref(), Some("dropbear"));
        assert_eq!(evidence.version, None);
    }

    #[test]
    fn smtp_is_recognised_with_its_product() {
        let evidence = parse(b"220 mail.example.com ESMTP Postfix (Debian/GNU)\r\n").unwrap();
        assert_eq!(evidence.name, "smtp");
        assert_eq!(evidence.product.as_deref(), Some("Postfix"));
    }

    #[test]
    fn ftp_yields_product_and_version() {
        let evidence = parse(b"220 (vsFTPd 3.0.5)\r\n").unwrap();
        assert_eq!(evidence.name, "ftp");
        assert_eq!(evidence.product.as_deref(), Some("vsFTPd"));
        assert_eq!(evidence.version.as_deref(), Some("3.0.5"));
    }

    #[test]
    fn pop3_and_imap_are_distinguished() {
        assert_eq!(parse(b"+OK Dovecot ready.\r\n").unwrap().name, "pop3");
        assert_eq!(
            parse(b"* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n")
                .unwrap()
                .name,
            "imap"
        );
    }

    #[test]
    fn mysql_handshake_is_decoded() {
        let mut raw = vec![0x4a, 0x00, 0x00, 0x00, 10];
        raw.extend_from_slice(b"8.0.35-0ubuntu0.22.04.1\0");
        let evidence = parse(&raw).unwrap();
        assert_eq!(evidence.name, "mysql");
        assert_eq!(evidence.product.as_deref(), Some("MySQL"));
        assert_eq!(evidence.version.as_deref(), Some("8.0.35-0ubuntu0.22.04.1"));
    }

    #[test]
    fn mariadb_is_distinguished_from_mysql() {
        let mut raw = vec![0x4a, 0x00, 0x00, 0x00, 10];
        raw.extend_from_slice(b"5.5.5-10.11.2-MariaDB-1\0");
        assert_eq!(parse(&raw).unwrap().product.as_deref(), Some("MariaDB"));
    }

    /// Une bannière illisible reste une observation, mais ne doit pas être
    /// nommée : prétendre savoir serait une invention.
    #[test]
    fn an_unreadable_banner_is_not_given_a_name() {
        let evidence = parse(&[0x01, 0x02, 0x03, 0xff, 0xfe]).unwrap();
        assert_eq!(evidence.name, "unknown");
        assert!(evidence.product.is_none());
        assert!(evidence.raw_excerpt.is_some());
    }

    /// Les caractères de contrôle sont neutralisés : un extrait affiché ou
    /// journalisé ne doit pas pouvoir porter de séquence d'échappement.
    #[test]
    fn control_characters_are_neutralised_in_the_excerpt() {
        let evidence = parse(b"SSH-2.0-Test\x1b[31mROUGE\x07\r\n").unwrap();
        let excerpt = evidence.raw_excerpt.unwrap();
        assert!(!excerpt.contains('\x1b'), "{excerpt:?}");
        assert!(!excerpt.contains('\x07'), "{excerpt:?}");
    }

    /// Une bannière très longue doit être tronquée, sans quoi un service
    /// bavard remplirait la base.
    #[test]
    fn a_long_banner_is_truncated() {
        let raw = vec![b'A'; 4096];
        let excerpt = parse(&raw).unwrap().raw_excerpt.unwrap();
        assert_eq!(excerpt.chars().count(), MAX_EXCERPT_CHARS);
    }
}
