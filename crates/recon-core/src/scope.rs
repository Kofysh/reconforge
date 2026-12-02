//! Contrôle des périmètres réseau autorisés.
//!
//! C'est la barrière de sécurité centrale de ReconForge : aucune cible ne peut
//! être sondée sans avoir franchi [`ScopePolicy::authorize`].
//!
//! # Principes
//!
//! **Refus par défaut.** Une politique sans aucun périmètre n'autorise rien.
//! L'absence de configuration ne doit jamais se traduire par une permission :
//! c'est la différence entre une erreur de configuration bénigne et un outil
//! de scan ouvert sur tout l'espace d'adressage.
//!
//! **Inclusion totale exigée.** Une cible n'est autorisée que si elle tient
//! *entièrement* dans un périmètre. Un recouvrement partiel est refusé : sans
//! cette règle, `10.0.0.0/8` serait approuvé par un périmètre `10.0.0.0/24`,
//! au prétexte que les deux se recoupent.
//!
//! **Source unique.** Les périmètres proviennent du fichier de configuration
//! du serveur. Aucun point d'entrée de l'API ne les modifie : changer ce que
//! ReconForge a le droit de sonder relève de l'administration de la machine,
//! pas d'une action d'interface.

use serde::{Deserialize, Serialize};

use crate::net::IpCidr;

/// Refus opposé à une demande de scan.
///
/// Ces variantes sont exposées telles quelles au client, car elles ne
/// révèlent rien d'interne : elles décrivent la demande, pas le serveur.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScopeError {
    /// Aucun périmètre n'est configuré, donc rien n'est autorisé.
    #[error("aucun périmètre autorisé n'est configuré : toute cible est refusée")]
    NoScopesConfigured,

    /// La cible ne tient dans aucun périmètre autorisé.
    ///
    /// Correspond à un `403 Forbidden` : ce n'est pas une erreur de saisie,
    /// c'est une interdiction.
    #[error("la cible {target} ne figure dans aucun périmètre autorisé")]
    OutsideAuthorizedScopes {
        /// Cible demandée.
        target: IpCidr,
    },

    /// La cible est autorisée mais dépasse la taille maximale admise.
    ///
    /// Le nombre demandé est un `u128` : un bloc IPv6 en couvre bien plus
    /// qu'un `u64` ne peut en représenter.
    ///
    /// Correspond à un `413 Payload Too Large`, et se distingue délibérément
    /// du refus de périmètre : les deux appellent des corrections opposées.
    #[error(
        "la cible {target} couvre {requested} adresses, \
         au-delà de la limite de {limit}"
    )]
    TooManyAddresses {
        /// Cible demandée.
        target: IpCidr,
        /// Nombre d'adresses couvertes.
        requested: u128,
        /// Limite configurée.
        limit: u128,
    },
}

/// Un périmètre réseau que l'opérateur a déclaré pouvoir auditer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizedScope {
    /// Bloc d'adresses couvert.
    pub cidr: IpCidr,
    /// Libellé lisible, affiché dans l'interface.
    #[serde(default)]
    pub label: Option<String>,
    /// Permet de désactiver un périmètre sans le supprimer.
    #[serde(default = "default_true")]
    pub enabled: bool,
}

const fn default_true() -> bool {
    true
}

impl AuthorizedScope {
    /// Construit un périmètre actif.
    #[must_use]
    pub fn new(cidr: IpCidr, label: Option<String>) -> Self {
        Self {
            cidr,
            label,
            enabled: true,
        }
    }
}

/// Règles décidant de ce qui peut être scanné.
#[derive(Debug, Clone)]
pub struct ScopePolicy {
    scopes: Vec<AuthorizedScope>,
    max_addresses_per_scan: u128,
}

impl ScopePolicy {
    /// Construit une politique à partir des périmètres déclarés.
    #[must_use]
    pub fn new(scopes: Vec<AuthorizedScope>, max_addresses_per_scan: u128) -> Self {
        Self {
            scopes,
            max_addresses_per_scan,
        }
    }

    /// Périmètres déclarés, actifs ou non.
    #[must_use]
    pub fn scopes(&self) -> &[AuthorizedScope] {
        &self.scopes
    }

    /// Nombre maximal d'adresses admis pour un scan.
    #[must_use]
    pub const fn max_addresses_per_scan(&self) -> u128 {
        self.max_addresses_per_scan
    }

    /// Autorise une cible, ou explique le refus.
    ///
    /// En cas de succès, renvoie le périmètre qui a permis l'autorisation :
    /// le scan le référencera, de sorte qu'une modification ultérieure de la
    /// configuration n'efface pas la trace de ce qui avait été approuvé.
    ///
    /// # Ordre des contrôles
    ///
    /// L'appartenance au périmètre est vérifiée **avant** la taille. Une
    /// cible hors périmètre est refusée pour cette raison seule, sans que le
    /// serveur indique par ailleurs si sa taille aurait convenu — une réponse
    /// de refus n'a pas à renseigner sur les limites internes.
    ///
    /// # Erreurs
    ///
    /// Voir [`ScopeError`].
    pub fn authorize(&self, target: IpCidr) -> Result<&AuthorizedScope, ScopeError> {
        let mut has_enabled_scope = false;
        let mut matched = None;
        for scope in &self.scopes {
            if !scope.enabled {
                continue;
            }
            has_enabled_scope = true;
            if scope.cidr.contains_block(target) {
                matched = Some(scope);
                break;
            }
        }

        if !has_enabled_scope {
            return Err(ScopeError::NoScopesConfigured);
        }
        let scope = matched.ok_or(ScopeError::OutsideAuthorizedScopes { target })?;

        let requested = target.address_count();
        if requested > self.max_addresses_per_scan {
            return Err(ScopeError::TooManyAddresses {
                target,
                requested,
                limit: self.max_addresses_per_scan,
            });
        }

        Ok(scope)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(s: &str) -> IpCidr {
        s.parse().unwrap()
    }

    fn scope(s: &str) -> AuthorizedScope {
        AuthorizedScope::new(cidr(s), None)
    }

    fn policy(scopes: &[&str]) -> ScopePolicy {
        ScopePolicy::new(scopes.iter().map(|s| scope(s)).collect(), 1024)
    }

    /// Propriété la plus importante du module : sans configuration, rien ne
    /// passe. Une erreur de configuration ne doit jamais ouvrir l'outil.
    #[test]
    fn an_empty_policy_authorizes_nothing() {
        let empty = ScopePolicy::new(Vec::new(), 1024);
        for target in ["127.0.0.1/32", "192.168.1.0/24", "0.0.0.0/0"] {
            assert_eq!(
                empty.authorize(cidr(target)).unwrap_err(),
                ScopeError::NoScopesConfigured,
                "pour {target}"
            );
        }
    }

    /// Même chose si tous les périmètres sont désactivés : l'état « désactivé »
    /// doit être aussi fermé que l'absence de périmètre.
    #[test]
    fn a_fully_disabled_policy_authorizes_nothing() {
        let mut disabled = scope("192.168.1.0/24");
        disabled.enabled = false;
        let p = ScopePolicy::new(vec![disabled], 1024);
        assert_eq!(
            p.authorize(cidr("192.168.1.0/24")).unwrap_err(),
            ScopeError::NoScopesConfigured
        );
    }

    #[test]
    fn a_target_inside_a_scope_is_authorized() {
        let p = policy(&["192.168.50.0/24"]);
        assert!(p.authorize(cidr("192.168.50.0/24")).is_ok());
        assert!(p.authorize(cidr("192.168.50.128/25")).is_ok());
        assert!(p.authorize(cidr("192.168.50.42/32")).is_ok());
    }

    #[test]
    fn a_target_outside_every_scope_is_refused() {
        let p = policy(&["192.168.50.0/24"]);
        for target in ["192.168.51.0/24", "10.0.0.1/32", "8.8.8.8/32"] {
            assert_eq!(
                p.authorize(cidr(target)).unwrap_err(),
                ScopeError::OutsideAuthorizedScopes {
                    target: cidr(target)
                },
                "pour {target}"
            );
        }
    }

    /// Le recouvrement partiel ne suffit pas. Sans cette règle, déclarer
    /// `192.168.50.0/24` reviendrait à autoriser tout `192.168.0.0/16`.
    #[test]
    fn partial_overlap_is_not_enough() {
        let p = ScopePolicy::new(vec![scope("192.168.50.0/24")], u128::MAX);
        let wider = cidr("192.168.0.0/16");
        assert!(wider.contains_block(cidr("192.168.50.0/24")));
        assert_eq!(
            p.authorize(wider).unwrap_err(),
            ScopeError::OutsideAuthorizedScopes { target: wider }
        );
    }

    /// Une cible qui déborde d'une seule adresse doit être refusée.
    #[test]
    fn a_target_overflowing_by_one_address_is_refused() {
        let p = policy(&["10.0.0.0/24"]);
        assert!(p.authorize(cidr("10.0.0.255/32")).is_ok());
        assert!(p.authorize(cidr("10.0.1.0/32")).is_err());
        // /23 couvre 10.0.0.0 a 10.0.1.255 : deborde du /24.
        assert!(p.authorize(cidr("10.0.0.0/23")).is_err());
    }

    #[test]
    fn the_matching_scope_is_returned() {
        let p = ScopePolicy::new(
            vec![
                AuthorizedScope::new(cidr("10.0.0.0/8"), Some("laboratoire".into())),
                AuthorizedScope::new(cidr("192.168.0.0/16"), Some("bureau".into())),
            ],
            1024,
        );
        let matched = p.authorize(cidr("192.168.50.0/24")).unwrap();
        assert_eq!(matched.label.as_deref(), Some("bureau"));
    }

    #[test]
    fn a_disabled_scope_is_skipped_but_others_still_apply() {
        let mut off = scope("10.0.0.0/8");
        off.enabled = false;
        let p = ScopePolicy::new(vec![off, scope("192.168.0.0/16")], 1024);
        assert!(p.authorize(cidr("10.0.0.1/32")).is_err());
        assert!(p.authorize(cidr("192.168.1.0/24")).is_ok());
    }

    #[test]
    fn a_target_above_the_size_limit_is_refused() {
        let p = ScopePolicy::new(vec![scope("10.0.0.0/8")], 1024);
        // /22 = 1024 adresses : accepte, la limite est inclusive.
        assert!(p.authorize(cidr("10.0.0.0/22")).is_ok());
        // /21 = 2048 adresses : refuse.
        match p.authorize(cidr("10.0.0.0/21")).unwrap_err() {
            ScopeError::TooManyAddresses {
                requested, limit, ..
            } => {
                assert_eq!(requested, 2048);
                assert_eq!(limit, 1024);
            }
            other => panic!("variante inattendue : {other:?}"),
        }
    }

    /// Une cible hors périmètre ET trop grande doit être refusée pour le
    /// périmètre, pas pour la taille : le refus ne renseigne pas sur les
    /// limites internes du serveur.
    #[test]
    fn scope_is_checked_before_size() {
        let p = ScopePolicy::new(vec![scope("192.168.0.0/16")], 16);
        let target = cidr("10.0.0.0/8");
        assert_eq!(
            p.authorize(target).unwrap_err(),
            ScopeError::OutsideAuthorizedScopes { target }
        );
    }

    #[test]
    fn scopes_deserialize_from_configuration() {
        let json = r#"[
            {"cidr": "127.0.0.0/8", "label": "boucle locale"},
            {"cidr": "192.168.50.0/24", "label": "laboratoire", "enabled": false},
            {"cidr": "10.0.0.0/8"}
        ]"#;
        let scopes: Vec<AuthorizedScope> = serde_json::from_str(json).unwrap();
        assert_eq!(scopes.len(), 3);
        assert!(scopes[0].enabled, "enabled doit valoir true par défaut");
        assert!(!scopes[1].enabled);
        assert_eq!(scopes[2].label, None);
        assert_eq!(scopes[2].cidr, cidr("10.0.0.0/8"));
    }

    /// Un périmètre non canonique dans la configuration doit faire échouer le
    /// chargement, et non être corrigé en silence.
    #[test]
    fn a_non_canonical_scope_fails_to_load() {
        let json = r#"[{"cidr": "192.168.1.42/24"}]"#;
        assert!(serde_json::from_str::<Vec<AuthorizedScope>>(json).is_err());
    }
}
