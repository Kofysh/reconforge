//! Moteur natif de reconnaissance réseau.
//!
//! Le moteur découvre les machines et sonde les ports TCP à l'aide de sockets
//! asynchrones ordinaires. Il ne lance aucun processus externe : `nmap`,
//! `ping` et `arp` ne sont jamais invoqués. Les sondes ICMP et les lectures
//! d'adresse MAC passent par les API du système, dans le périmètre déjà
//! autorisé. Le risque d'injection de commandes est structurellement absent.
//!
//! # Indépendance vis-à-vis du stockage
//!
//! Cette crate ne dépend pas de `recon-storage`. Elle rapporte ce qu'elle
//! observe sur un canal et laisse son appelant décider du traitement, si bien
//! qu'un test peut exécuter un scan complet et collecter les événements dans
//! un `Vec` sans la moindre base de données.
//!
//! # Autorisation obligatoire
//!
//! [`run_scan`] n'accepte qu'un [`ScanPlan`], dont [`ScanPlan::authorize`] est
//! le seul constructeur. Lancer un scan sur une cible qui n'a pas franchi le
//! contrôle de périmètre ne compile pas.
//!
//! ```no_run
//! use std::time::Duration;
//! use recon_core::{AuthorizedScope, ScopePolicy};
//! use recon_engine::{EngineLimits, ScanPlan, ScanRequest, run_scan};
//! use tokio::sync::mpsc;
//! use tokio_util::sync::CancellationToken;
//!
//! # async fn exemple() -> Result<(), Box<dyn std::error::Error>> {
//! let policy = ScopePolicy::new(
//!     vec![AuthorizedScope::new("127.0.0.0/8".parse()?, None)],
//!     1024,
//! );
//! let plan = ScanPlan::authorize(
//!     &policy,
//!     EngineLimits::default(),
//!     ScanRequest {
//!         target: "127.0.0.1/32".parse()?,
//!         ports: "22,80,443".parse()?,
//!         concurrency: 16,
//!         connect_timeout: Duration::from_millis(500),
//!         connection_attempts_per_second: None,
//!         // Lecture strictement passive : rien n'est émis vers le service.
//!         read_banners: true,
//!         banner_timeout_ms: 400,
//!         resolve_hostnames: true,
//!         dns_timeout_ms: 500,
//!         read_mac_addresses: true,
//!         // Seule étape qui émet : une négociation TLS l'exige.
//!         inspect_tls: true,
//!     },
//! )?;
//!
//! let (sender, mut receiver) = mpsc::channel(256);
//! let outcome = run_scan(plan, sender, CancellationToken::new()).await;
//! while let Some(event) = receiver.recv().await {
//!     println!("{event:?}");
//! }
//! # let _ = outcome;
//! # Ok(())
//! # }
//! ```

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod banner;
mod dns;
pub mod event;
mod icmp;
mod neighbour;
pub mod plan;
mod rate_limit;
mod scan;
mod tcp;
pub mod tls;

pub use event::{EngineEvent, PortTally, ScanOutcome};
pub use plan::{EngineLimits, PlanError, ScanPlan, ScanRequest};
pub use scan::run_scan;
pub use tls::CertificateInfo;
