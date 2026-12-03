//! Inspection des certificats TLS.
//!
//! # La seule exception à la passivité
//!
//! Partout ailleurs, ReconForge se contente d'écouter. L'inspection TLS fait
//! exception, et ce n'est pas un choix : **une négociation TLS exige par
//! nature que le client parle en premier**. Activer cette inspection, c'est
//! donc accepter d'émettre un message `ClientHello` vers les ports concernés.
//!
//! C'est pourquoi elle est réglable, et pourquoi la documentation le dit
//! explicitement plutôt que de laisser croire que ReconForge reste muet en
//! toutes circonstances.
//!
//! # Pourquoi une vraie implémentation TLS
//!
//! Analyser le message `Certificate` à la main serait tentant, et ne
//! coûterait aucune dépendance. Mais TLS 1.3 **chiffre** ce message : la
//! méthode ne fonctionnerait qu'avec TLS 1.2, que les serveurs modernes
//! évitent. Elle ne donnerait donc rien sur la plupart des cibles réelles.
//!
//! # Aucune vérification de confiance
//!
//! Le vérificateur accepte tous les certificats, y compris auto-signés,
//! expirés ou de nom incorrect. C'est voulu : le but est **d'observer** ce que
//! la cible présente, pas de s'y connecter en confiance. Un laboratoire est
//! précisément peuplé de certificats auto-signés, et les refuser reviendrait à
//! ne rien voir.
//!
//! Aucune donnée n'est jamais échangée au-delà de la poignée de main.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Ce qu'un certificat révèle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateInfo {
    /// Sujet du certificat, sous forme lisible.
    pub subject: String,
    /// Autorité émettrice.
    pub issuer: String,
    /// Début de validité, en ISO-8601.
    pub not_before: String,
    /// Fin de validité, en ISO-8601.
    pub not_after: String,
    /// Noms alternatifs déclarés dans le certificat.
    pub subject_alt_names: Vec<String>,
    /// `true` si le sujet et l'émetteur coïncident.
    pub self_signed: bool,
    /// `true` si la date de fin de validité est dépassée.
    pub expired: bool,
}

/// Vérificateur qui accepte tout.
///
/// ReconForge **observe** ce que la cible présente ; il ne cherche pas à lui
/// faire confiance. Refuser un certificat auto-signé reviendrait à ne rien
/// voir sur un laboratoire, où ils sont la règle.
///
/// Ce vérificateur n'est utilisé que pour l'inspection, jamais pour établir
/// une connexion de confiance : aucune donnée n'est échangée au-delà de la
/// poignée de main.
#[derive(Debug)]
struct AcceptAnyCertificate;

impl ServerCertVerifier for AcceptAnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Construit la configuration cliente utilisée pour l'inspection.
fn inspection_config() -> Arc<ClientConfig> {
    let config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCertificate))
        .with_no_client_auth();
    Arc::new(config)
}

/// Tente une négociation TLS et retourne ce que la cible présente.
///
/// Renvoie `None` si le port ne parle pas TLS, si la négociation échoue, ou si
/// le délai expire. Aucun de ces cas n'est une erreur : la plupart des ports
/// ne parlent pas TLS.
pub(crate) async fn inspect(
    address: IpAddr,
    port: u16,
    timeout: Duration,
) -> Option<CertificateInfo> {
    let config = inspection_config();
    let connector = TlsConnector::from(config);
    // Le nom présenté dans l'extension SNI. Faute de nom d'hôte connu, on
    // présente l'adresse : un serveur configuré pour plusieurs domaines
    // répondra avec son certificat par défaut, ce qui reste observable.
    let server_name = ServerName::IpAddress(address.into());

    let stream = tokio::time::timeout(timeout, TcpStream::connect(SocketAddr::new(address, port)))
        .await
        .ok()?
        .ok()?;
    let session = tokio::time::timeout(timeout, connector.connect(server_name, stream))
        .await
        .ok()?
        .ok()?;

    let (_, connection) = session.get_ref();
    let chain = connection.peer_certificates()?;
    let leaf = chain.first()?;
    parse_certificate(leaf.as_ref())
}

/// Extrait d'un certificat ce qui est utile à un inventaire.
fn parse_certificate(der: &[u8]) -> Option<CertificateInfo> {
    use x509_parser::prelude::{FromDer, X509Certificate};

    let (_, certificate) = X509Certificate::from_der(der).ok()?;
    let subject = certificate.subject().to_string();
    let issuer = certificate.issuer().to_string();
    let validity = certificate.validity();

    let subject_alt_names = certificate
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|extension| {
            extension
                .value
                .general_names
                .iter()
                .filter_map(readable_name)
                .collect()
        })
        .unwrap_or_default();

    Some(CertificateInfo {
        self_signed: subject == issuer,
        expired: !validity.is_valid(),
        not_before: validity.not_before.to_string(),
        not_after: validity.not_after.to_string(),
        subject,
        issuer,
        subject_alt_names,
    })
}

/// Met en forme un nom alternatif de façon lisible.
///
/// La représentation par défaut est celle de la structure analysée —
/// `IPAddress(7f:00:00:01)` pour `127.0.0.1` — illisible dans un inventaire.
/// Les types qui n'apportent rien à un audit réseau sont écartés.
fn readable_name(name: &x509_parser::extensions::GeneralName<'_>) -> Option<String> {
    use x509_parser::extensions::GeneralName;

    Some(match name {
        GeneralName::DNSName(value) => (*value).to_owned(),
        GeneralName::RFC822Name(value) => (*value).to_owned(),
        GeneralName::URI(value) => (*value).to_owned(),
        GeneralName::IPAddress(bytes) => match bytes.len() {
            4 => std::net::Ipv4Addr::from([bytes[0], bytes[1], bytes[2], bytes[3]]).to_string(),
            16 => {
                let mut octets = [0_u8; 16];
                octets.copy_from_slice(bytes);
                std::net::Ipv6Addr::from(octets).to_string()
            }
            // Longueur inattendue : ne rien afficher vaut mieux qu'afficher
            // une adresse fausse.
            _ => return None,
        },
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Un port qui ne parle pas TLS ne doit produire ni certificat ni erreur.
    #[tokio::test]
    async fn a_plain_tcp_port_yields_no_certificate() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("liaison");
        let port = listener.local_addr().expect("adresse").port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });

        let found = inspect(
            "127.0.0.1".parse().expect("adresse"),
            port,
            Duration::from_millis(500),
        )
        .await;
        assert!(found.is_none(), "obtenu {found:?}");
    }

    /// Un port fermé ne doit pas faire échouer l'inspection.
    #[tokio::test]
    async fn a_closed_port_yields_no_certificate() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("liaison");
        let port = listener.local_addr().expect("adresse").port();
        drop(listener);

        let found = inspect(
            "127.0.0.1".parse().expect("adresse"),
            port,
            Duration::from_millis(300),
        )
        .await;
        assert!(found.is_none());
    }

    /// Les noms alternatifs doivent être lisibles : une adresse affichée en
    /// octets hexadécimaux n'a aucune valeur dans un inventaire.
    #[test]
    fn alternative_names_are_rendered_readably() {
        use x509_parser::extensions::GeneralName;

        assert_eq!(
            readable_name(&GeneralName::DNSName("lab.example.test")),
            Some("lab.example.test".to_owned())
        );
        assert_eq!(
            readable_name(&GeneralName::IPAddress(&[127, 0, 0, 1])),
            Some("127.0.0.1".to_owned())
        );
        let v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        assert_eq!(
            readable_name(&GeneralName::IPAddress(&v6)),
            Some("2001:db8::1".to_owned())
        );
    }

    /// Une adresse de longueur inattendue ne doit pas être affichée : une
    /// adresse fausse vaut moins que pas d'adresse du tout.
    #[test]
    fn a_malformed_address_is_omitted() {
        use x509_parser::extensions::GeneralName;
        assert_eq!(readable_name(&GeneralName::IPAddress(&[1, 2, 3])), None);
    }

    /// Un certificat illisible ne doit produire aucune information inventée.
    #[test]
    fn malformed_der_yields_nothing() {
        assert!(parse_certificate(&[]).is_none());
        assert!(parse_certificate(&[0x30, 0x00]).is_none());
        assert!(parse_certificate(b"ceci n'est pas un certificat").is_none());
    }
}
