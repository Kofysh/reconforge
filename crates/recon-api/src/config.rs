//! Chargement et validation de la configuration du serveur.
//!
//! Le fichier TOML est la source de vérité. Quelques clés peuvent être
//! surchargées par variables d'environnement, pour les déploiements en
//! conteneur où écrire un fichier est malcommode.
//!
//! # Refus par défaut
//!
//! En l'absence de fichier de configuration, le serveur démarre **sans aucun
//! périmètre autorisé** : il refuse alors toute cible. Fournir une liste vide
//! par défaut, ou pire une valeur commode comme la boucle locale, ferait
//! dépendre la sécurité de l'outil d'un oubli de configuration.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use recon_core::{AuthorizedScope, ScopePolicy};
use recon_engine::EngineLimits;
use serde::{Deserialize, Serialize};

/// Variable d'environnement désignant le fichier de configuration.
const CONFIG_PATH_VAR: &str = "RECONFORGE_CONFIG";
/// Chemin du fichier de configuration par défaut.
const DEFAULT_CONFIG_PATH: &str = "reconforge.toml";

/// Ce qui peut empêcher le serveur de démarrer.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// Le fichier existe mais n'a pas pu être lu.
    #[error("impossible de lire le fichier de configuration {path}")]
    Unreadable {
        /// Chemin concerné.
        path: PathBuf,
        /// Cause.
        #[source]
        source: std::io::Error,
    },

    /// Le fichier n'est pas du TOML valide, ou ne correspond pas au schéma.
    #[error("configuration invalide dans {path}")]
    Invalid {
        /// Chemin concerné.
        path: PathBuf,
        /// Cause.
        #[source]
        source: toml::de::Error,
    },

    /// L'adresse d'écoute n'est pas analysable.
    #[error("adresse d'écoute invalide : {value}")]
    InvalidListenAddress {
        /// Valeur fournie.
        value: String,
    },

    /// Écoute hors boucle locale sans jeton d'authentification.
    ///
    /// Le serveur refuse de démarrer plutôt que d'exposer sans protection un
    /// outil capable de scanner les périmètres autorisés.
    #[error(
        "écoute sur {listen}, hors boucle locale, sans jeton d'authentification : \
         définir server.token, ou écouter sur 127.0.0.1"
    )]
    MissingToken {
        /// Adresse demandée.
        listen: SocketAddr,
    },
}

/// Réglages du serveur HTTP.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Adresse d'écoute.
    #[serde(default = "default_listen")]
    pub listen: String,
    /// Jeton exigé hors boucle locale.
    #[serde(default)]
    pub token: Option<String>,
}

fn default_listen() -> String {
    "127.0.0.1:8080".to_owned()
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            token: None,
        }
    }
}

/// Emplacement de la base.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    /// Chemin du fichier SQLite.
    #[serde(default = "default_db_path")]
    pub path: PathBuf,
}

fn default_db_path() -> PathBuf {
    PathBuf::from("reconforge.db")
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            path: default_db_path(),
        }
    }
}

/// Plafonds et valeurs par défaut du moteur.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngineConfig {
    /// Adresses admises pour un scan.
    #[serde(default = "d_max_addresses")]
    pub max_addresses_per_scan: u64,
    /// Sondes admises pour un scan.
    #[serde(default = "d_max_probes")]
    pub max_probes_per_scan: u64,
    /// Ports admis pour un scan.
    #[serde(default = "d_max_ports")]
    pub max_ports_per_scan: u32,
    /// Concurrence appliquée si la requête n'en demande pas.
    #[serde(default = "d_default_concurrency")]
    pub default_concurrency: usize,
    /// Plafond de concurrence, non franchissable par une requête.
    #[serde(default = "d_max_concurrency")]
    pub max_concurrency: usize,
    /// Délai par connexion, en millisecondes.
    #[serde(default = "d_timeout")]
    pub connect_timeout_ms: u64,
    /// Tentatives de connexion par seconde, ou 0 pour ne pas limiter.
    #[serde(default = "d_rate")]
    pub connection_attempts_per_second: u32,
    /// Scans pouvant s'exécuter simultanément.
    #[serde(default = "d_concurrent_scans")]
    pub max_concurrent_scans: usize,
    /// Lire par défaut ce que les services annoncent spontanément.
    ///
    /// Strictement passif : aucune charge utile n'est émise. Activé par
    /// défaut, car c'est ce qui distingue un service réellement identifié d'un
    /// service simplement supposé d'après son numéro de port.
    #[serde(default = "d_read_banners")]
    pub read_banners: bool,
    /// Durée d'attente d'une bannière, en millisecondes.
    #[serde(default = "d_banner_timeout")]
    pub banner_timeout_ms: u64,
    /// Chercher par défaut le nom d'hôte des machines détectées.
    #[serde(default = "d_resolve_hostnames")]
    pub resolve_hostnames: bool,
    /// Durée d'attente d'une résolution inverse, en millisecondes.
    #[serde(default = "d_dns_timeout")]
    pub dns_timeout_ms: u64,
    /// Chercher les adresses MAC dans le cache de voisinage du noyau.
    ///
    /// N'émet aucun paquet et n'exige aucun privilège. N'aboutit que pour les
    /// machines du même segment de niveau 2.
    #[serde(default = "d_read_mac")]
    pub read_mac_addresses: bool,
    /// Inspecter les certificats TLS des ports qui s'y prêtent.
    ///
    /// **Seule étape du moteur qui émet quoi que ce soit** : une négociation
    /// TLS exige par nature que le client parle en premier. Désactivée par
    /// défaut, pour que le comportement par défaut de ReconForge reste
    /// strictement passif.
    #[serde(default)]
    pub inspect_tls: bool,
}

const fn d_max_addresses() -> u64 {
    1024
}
const fn d_max_probes() -> u64 {
    50_000
}
const fn d_max_ports() -> u32 {
    65_535
}
const fn d_default_concurrency() -> usize {
    256
}
const fn d_max_concurrency() -> usize {
    1024
}
const fn d_timeout() -> u64 {
    1000
}
const fn d_rate() -> u32 {
    1000
}
const fn d_concurrent_scans() -> usize {
    2
}
const fn d_read_banners() -> bool {
    true
}
const fn d_banner_timeout() -> u64 {
    400
}
const fn d_resolve_hostnames() -> bool {
    true
}
const fn d_dns_timeout() -> u64 {
    500
}
const fn d_read_mac() -> bool {
    true
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            max_addresses_per_scan: d_max_addresses(),
            max_probes_per_scan: d_max_probes(),
            max_ports_per_scan: d_max_ports(),
            default_concurrency: d_default_concurrency(),
            max_concurrency: d_max_concurrency(),
            connect_timeout_ms: d_timeout(),
            connection_attempts_per_second: d_rate(),
            max_concurrent_scans: d_concurrent_scans(),
            read_banners: d_read_banners(),
            banner_timeout_ms: d_banner_timeout(),
            resolve_hostnames: d_resolve_hostnames(),
            dns_timeout_ms: d_dns_timeout(),
            read_mac_addresses: d_read_mac(),
            inspect_tls: false,
        }
    }
}

impl EngineConfig {
    /// Plafonds tels que le moteur les attend.
    ///
    /// Les compteurs du fichier de configuration restent en `u64` : le format
    /// TOML ne représente pas d'entier plus large, et aucune valeur
    /// raisonnable n'en a besoin. Le moteur, lui, compte en `u128` pour
    /// pouvoir refuser un bloc IPv6 sans déborder en chemin.
    #[must_use]
    pub const fn limits(&self) -> EngineLimits {
        EngineLimits {
            max_concurrency: self.max_concurrency,
            max_ports_per_scan: self.max_ports_per_scan,
            max_probes_per_scan: self.max_probes_per_scan as u128,
        }
    }
}

/// Configuration complète.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Serveur HTTP.
    #[serde(default)]
    pub server: ServerConfig,
    /// Base de données.
    #[serde(default)]
    pub storage: StorageConfig,
    /// Moteur.
    #[serde(default)]
    pub engine: EngineConfig,
    /// Périmètres autorisés. Vide par défaut : rien n'est autorisé.
    #[serde(default)]
    pub scopes: Vec<AuthorizedScope>,
}

impl Config {
    /// Charge la configuration depuis le chemin indiqué, ou les défauts si le
    /// fichier n'existe pas.
    ///
    /// # Erreurs
    ///
    /// Échoue si le fichier existe mais est illisible ou invalide, ou si les
    /// réglages obtenus sont incohérents.
    pub fn load(path: Option<&Path>) -> Result<Self, ConfigError> {
        let path = path.map_or_else(
            || {
                std::env::var(CONFIG_PATH_VAR)
                    .map_or_else(|_| PathBuf::from(DEFAULT_CONFIG_PATH), PathBuf::from)
            },
            Path::to_path_buf,
        );

        let mut config = if path.exists() {
            let text =
                std::fs::read_to_string(&path).map_err(|source| ConfigError::Unreadable {
                    path: path.clone(),
                    source,
                })?;
            toml::from_str(&text).map_err(|source| ConfigError::Invalid {
                path: path.clone(),
                source,
            })?
        } else {
            tracing::warn!(
                path = %path.display(),
                "aucun fichier de configuration : démarrage sans périmètre autorisé, \
                 toute cible sera refusée"
            );
            Self::default()
        };

        config.apply_environment();
        config.validate()?;
        Ok(config)
    }

    /// Applique les surcharges d'environnement.
    ///
    /// Limitées aux clés utiles en conteneur. Tout le reste passe par le
    /// fichier, qui se relit et se versionne.
    fn apply_environment(&mut self) {
        if let Ok(listen) = std::env::var("RECONFORGE__SERVER__LISTEN") {
            self.server.listen = listen;
        }
        if let Ok(token) = std::env::var("RECONFORGE__SERVER__TOKEN") {
            self.server.token = Some(token);
        }
        if let Ok(path) = std::env::var("RECONFORGE__STORAGE__PATH") {
            self.storage.path = PathBuf::from(path);
        }
    }

    /// Vérifie la cohérence des réglages.
    ///
    /// # Erreurs
    ///
    /// Échoue si l'adresse est invalide, ou si une écoute hors boucle locale
    /// n'est pas protégée par un jeton.
    fn validate(&self) -> Result<(), ConfigError> {
        let listen = self.listen_addr()?;
        let protected = self
            .server
            .token
            .as_ref()
            .is_some_and(|token| !token.trim().is_empty());
        if !listen.ip().is_loopback() && !protected {
            return Err(ConfigError::MissingToken { listen });
        }
        Ok(())
    }

    /// Adresse d'écoute analysée.
    ///
    /// # Erreurs
    ///
    /// Échoue si la valeur configurée n'est pas une adresse valide.
    pub fn listen_addr(&self) -> Result<SocketAddr, ConfigError> {
        self.server
            .listen
            .parse()
            .map_err(|_| ConfigError::InvalidListenAddress {
                value: self.server.listen.clone(),
            })
    }

    /// Politique de périmètres correspondant à cette configuration.
    #[must_use]
    pub fn scope_policy(&self) -> ScopePolicy {
        ScopePolicy::new(
            self.scopes.clone(),
            u128::from(self.engine.max_addresses_per_scan),
        )
    }

    /// Jeton exigé, le cas échéant.
    #[must_use]
    pub fn token(&self) -> Option<&str> {
        self.server
            .token
            .as_deref()
            .map(str::trim)
            .filter(|token| !token.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(toml_text: &str) -> Config {
        toml::from_str(toml_text).expect("configuration valide")
    }

    /// Propriété essentielle : sans configuration, aucun périmètre n'est
    /// autorisé, donc aucune cible n'est scannable.
    #[test]
    fn the_default_configuration_authorizes_nothing() {
        let config = Config::default();
        assert!(config.scopes.is_empty());
        let policy = config.scope_policy();
        assert!(policy.authorize("127.0.0.1/32".parse().unwrap()).is_err());
    }

    #[test]
    fn the_default_listen_address_is_loopback() {
        let config = Config::default();
        assert!(config.listen_addr().unwrap().ip().is_loopback());
        assert!(config.validate().is_ok());
    }

    /// Exposer l'outil sur une interface routable sans jeton doit empêcher le
    /// démarrage, et non produire un simple avertissement.
    #[test]
    fn listening_beyond_loopback_without_a_token_is_refused() {
        let config = parse(
            r#"[server]
listen = "0.0.0.0:8080"
"#,
        );
        assert!(matches!(
            config.validate(),
            Err(ConfigError::MissingToken { .. })
        ));
    }

    #[test]
    fn listening_beyond_loopback_with_a_token_is_accepted() {
        let config = parse(
            r#"[server]
listen = "0.0.0.0:8080"
token = "un-jeton"
"#,
        );
        assert!(config.validate().is_ok());
        assert_eq!(config.token(), Some("un-jeton"));
    }

    /// Un jeton vide ou fait d'espaces ne protège rien : il doit être traité
    /// comme absent.
    #[test]
    fn a_blank_token_does_not_count_as_protection() {
        let config = parse(
            r#"[server]
listen = "0.0.0.0:8080"
token = "   "
"#,
        );
        assert_eq!(config.token(), None);
        assert!(matches!(
            config.validate(),
            Err(ConfigError::MissingToken { .. })
        ));
    }

    #[test]
    fn scopes_are_read_from_the_file() {
        let config = parse(
            r#"[[scopes]]
cidr = "192.168.50.0/24"
label = "laboratoire"
"#,
        );
        let policy = config.scope_policy();
        assert!(policy.authorize("192.168.50.0/24".parse().unwrap()).is_ok());
        assert!(policy.authorize("10.0.0.0/8".parse().unwrap()).is_err());
    }

    /// Une clé inconnue doit faire échouer le chargement : une faute de frappe
    /// dans un réglage de sécurité passerait sinon inaperçue.
    #[test]
    fn an_unknown_key_is_rejected() {
        let error = toml::from_str::<Config>("[server]\nlisten_adress = \"x\"\n");
        assert!(error.is_err(), "la faute de frappe devait être signalée");
    }

    #[test]
    fn a_non_canonical_scope_fails_to_load() {
        assert!(toml::from_str::<Config>("[[scopes]]\ncidr = \"192.168.1.42/24\"\n").is_err());
    }

    #[test]
    fn an_invalid_listen_address_is_reported() {
        let config = parse("[server]\nlisten = \"pas-une-adresse\"\n");
        assert!(matches!(
            config.listen_addr(),
            Err(ConfigError::InvalidListenAddress { .. })
        ));
    }
}
