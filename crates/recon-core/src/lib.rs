//! Modèles métier et vocabulaire partagé de ReconForge.
//!
//! Cette crate contient les types sur lesquels toutes les autres s'accordent,
//! et rien d'autre. Elle n'effectue aucune entrée-sortie, n'ouvre aucun socket
//! et ne touche à aucune base de données, ce qui la rend peu coûteuse à tester
//! de façon exhaustive.
//!
//! # Position dans le workspace
//!
//! `recon-core` se situe tout en bas de la pile :
//!
//! ```text
//!              recon-core
//!            /            \
//!   recon-engine        recon-storage
//!            \            /
//!              recon-api
//! ```
//!
//! Point essentiel : `recon-engine` ne dépend pas de `recon-storage`. Le moteur
//! de scan émet ses observations, et la couche API décide de ce qui est
//! persisté. C'est ce qui rend le moteur testable sans base de données.

// Les modules de test s'affranchissent délibérément de l'interdiction de
// `unwrap` et `expect` : dans un test, une panique *est* le rapport d'échec, et
// forcer la propagation d'erreur y masquerait l'intention.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod cve;
pub mod model;
pub mod net;
pub mod os_hint;
pub mod oui;
pub mod port;
pub mod scope;
pub mod service;

pub use cve::{CveMatch, correlate};
pub use model::{
    IcmpState, PortState, Reachability, ScanState, ServiceConfidence, ServiceSource, UnknownVariant,
};
pub use net::{CidrError, IpCidr};
pub use os_hint::{OsHint, hint_from_text};
pub use oui::{vendor_for_mac, vendor_for_oui};
pub use port::{PortSpec, PortSpecError};
pub use scope::{AuthorizedScope, ScopeError, ScopePolicy};
pub use service::{ServiceEvidence, is_likely_tls, well_known_service};
