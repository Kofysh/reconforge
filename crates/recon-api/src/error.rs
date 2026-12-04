//! Format d'erreur unifié de l'API.
//!
//! # Deux vocabulaires distincts
//!
//! Les erreurs internes — SQLite, entrées-sorties, variantes `thiserror` des
//! autres crates — ne sont **jamais** exposées telles quelles. Elles sont
//! traduites vers un ensemble **fini et public** de codes, et leur message
//! d'origine part dans la journalisation, pas dans la réponse.
//!
//! Sans cette séparation, un message d'erreur SQLite livrerait un fragment de
//! requête ou un chemin de fichier à quiconque interroge l'API.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use utoipa::ToSchema;

/// Code d'erreur public.
///
/// Cet ensemble est fini et stable : le frontend peut s'y fier pour décider
/// quoi afficher, sans analyser un message en langue naturelle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// Requête mal formée ou valeur invalide.
    ValidationFailed,
    /// Cible hors des périmètres autorisés.
    ScopeViolation,
    /// Cible trop grande pour les plafonds du serveur.
    RangeTooLarge,
    /// Authentification absente ou invalide.
    Unauthorized,
    /// Ressource inexistante.
    NotFound,
    /// Opération incompatible avec l'état courant.
    Conflict,
    /// Trop de scans simultanés.
    TooManyScans,
    /// Défaillance interne. Aucun détail n'accompagne ce code.
    Internal,
}

impl ErrorCode {
    /// Statut HTTP associé.
    const fn status(self) -> StatusCode {
        match self {
            Self::ValidationFailed => StatusCode::BAD_REQUEST,
            // Un refus de périmètre est une interdiction, pas une faute de
            // syntaxe : 403 et non 400.
            Self::ScopeViolation => StatusCode::FORBIDDEN,
            Self::RangeTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Conflict => StatusCode::CONFLICT,
            Self::TooManyScans => StatusCode::TOO_MANY_REQUESTS,
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

/// Corps d'une réponse d'erreur.
#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorBody {
    /// Code stable, destiné au programme appelant.
    pub code: ErrorCode,
    /// Message destiné à l'opérateur. Ne contient aucun détail interne.
    pub message: String,
}

/// Enveloppe de la réponse d'erreur.
#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorResponse {
    /// Erreur rencontrée.
    pub error: ErrorBody,
}

/// Erreur renvoyée par un gestionnaire de route.
#[derive(Debug)]
pub struct ApiError {
    code: ErrorCode,
    message: String,
}

impl ApiError {
    /// Construit une erreur destinée au client.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// Ressource introuvable.
    pub fn not_found(entity: &str) -> Self {
        Self::new(ErrorCode::NotFound, format!("{entity} introuvable"))
    }

    /// Défaillance interne.
    ///
    /// Le message d'origine est journalisé puis remplacé par un texte neutre :
    /// le client apprend que quelque chose a échoué, rien de plus.
    pub fn internal(context: &str, source: &dyn std::fmt::Display) -> Self {
        tracing::error!(context, error = %source, "erreur interne");
        Self::new(
            ErrorCode::Internal,
            "une erreur interne est survenue, consultez les journaux du serveur",
        )
    }

    /// Code public de cette erreur.
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        self.code
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = self.code.status();
        let body = ErrorResponse {
            error: ErrorBody {
                code: self.code,
                message: self.message,
            },
        };
        (status, Json(body)).into_response()
    }
}

impl From<recon_core::ScopeError> for ApiError {
    fn from(error: recon_core::ScopeError) -> Self {
        use recon_core::ScopeError as E;
        match &error {
            E::NoScopesConfigured | E::OutsideAuthorizedScopes { .. } => {
                Self::new(ErrorCode::ScopeViolation, error.to_string())
            }
            E::TooManyAddresses { .. } => Self::new(ErrorCode::RangeTooLarge, error.to_string()),
        }
    }
}

impl From<recon_engine::PlanError> for ApiError {
    fn from(error: recon_engine::PlanError) -> Self {
        use recon_engine::PlanError as E;
        match error {
            E::Scope(scope) => scope.into(),
            E::TooManyProbes { .. } => Self::new(ErrorCode::RangeTooLarge, error.to_string()),
            E::Ports(_) | E::ZeroConcurrency | E::ConcurrencyAboveLimit { .. } | E::ZeroTimeout => {
                Self::new(ErrorCode::ValidationFailed, error.to_string())
            }
        }
    }
}

impl From<recon_storage::StorageError> for ApiError {
    fn from(error: recon_storage::StorageError) -> Self {
        use recon_storage::StorageError as E;
        match &error {
            E::NotFound { entity } => Self::not_found(entity),
            // Les messages de SQLite peuvent contenir un fragment de requête
            // ou un chemin de fichier : ils restent dans les journaux.
            E::Database(_) | E::Migration(_) | E::UnexpectedValue { .. } => {
                Self::internal("storage", &error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_code_maps_to_its_http_status() {
        assert_eq!(
            ErrorCode::ValidationFailed.status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(ErrorCode::ScopeViolation.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            ErrorCode::RangeTooLarge.status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(ErrorCode::NotFound.status(), StatusCode::NOT_FOUND);
        assert_eq!(ErrorCode::Conflict.status(), StatusCode::CONFLICT);
        assert_eq!(
            ErrorCode::Internal.status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    /// Un refus de périmètre doit être un 403 : c'est une interdiction, pas
    /// une erreur de saisie.
    #[test]
    fn a_scope_refusal_is_forbidden_not_bad_request() {
        let error: ApiError = recon_core::ScopeError::OutsideAuthorizedScopes {
            target: "10.0.0.0/8".parse().unwrap(),
        }
        .into();
        assert_eq!(error.code(), ErrorCode::ScopeViolation);
        assert_eq!(error.code().status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn a_target_too_large_is_distinguished_from_a_scope_refusal() {
        let error: ApiError = recon_core::ScopeError::TooManyAddresses {
            target: "10.0.0.0/8".parse().unwrap(),
            requested: 16_777_216,
            limit: 1024,
        }
        .into();
        assert_eq!(error.code(), ErrorCode::RangeTooLarge);
    }

    /// Le message d'une erreur interne ne doit rien révéler de l'intérieur.
    #[test]
    fn an_internal_error_reveals_nothing() {
        let error = ApiError::internal("test", &"table « scans » absente : /srv/data/x.db");
        assert_eq!(error.code(), ErrorCode::Internal);
        assert!(!error.message.contains("scans"), "{}", error.message);
        assert!(!error.message.contains("/srv"), "{}", error.message);
    }
}
