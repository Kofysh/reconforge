//! Gestion du cycle de vie des scans.
//!
//! # Pas de file d'attente externe
//!
//! Le §6 du cahier des charges proscrit Redis ou tout autre courtier tant
//! qu'une solution interne suffit. Ici, un sémaphore borne le nombre de scans
//! simultanés. Un créneau est réservé avant la création du scan : une demande
//! supplémentaire reçoit immédiatement HTTP 429. Une table associe chaque
//! scan admis à son jeton d'annulation.
//!
//! # Dérivation du flux
//!
//! Le moteur publie sur un canal unique. Une tâche intermédiaire le dérive
//! vers deux destinations : la persistance, qui doit tout recevoir, et un
//! canal de diffusion pour les clients SSE, qui peuvent en perdre sans
//! conséquence puisque l'état complet reste interrogeable en REST.
//!
//! ```text
//!   moteur ──mpsc──▶ dérivation ──┬──mpsc──▶ écrivain unique ──▶ SQLite
//!                                 └──broadcast──▶ clients SSE
//! ```

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use recon_core::{ScanState, ScopePolicy};
use recon_engine::{EngineEvent, ScanPlan, ScanRequest, run_scan};
use recon_storage::scans::{self, NewScan, ScanId};
use recon_storage::{Database, persist_scan};
use serde::Serialize;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, broadcast, mpsc};
use tokio_util::sync::CancellationToken;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::config::EngineConfig;
use crate::error::{ApiError, ErrorCode};

/// Mise à jour diffusée aux clients SSE.
///
/// Distincte de [`EngineEvent`] : c'est une représentation destinée au
/// réseau, stable et sérialisable, que le frontend consomme directement.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ScanUpdate {
    /// Le scan démarre.
    Started {
        /// Adresses à parcourir.
        addresses: u64,
        /// Ports par adresse.
        ports: u32,
        /// Sondes prévues.
        probes: u64,
    },
    /// Un port ouvert a été découvert.
    PortOpen {
        /// Machine concernée.
        address: String,
        /// Port ouvert.
        port: u16,
        /// Latence mesurée, en microsecondes.
        latency_us: u64,
        /// Service identifié, lorsqu'une bannière a été lue.
        ///
        /// Absent lorsque rien n'a été observé : la déduction d'après le
        /// numéro de port n'est pas diffusée en direct, pour ne pas donner à
        /// une convention l'apparence d'une découverte.
        service: Option<String>,
    },
    /// Une sonde n'a pas pu être effectuée pour une raison locale.
    ProbeFailed {
        /// Machine concernée.
        address: String,
        /// Port concerné.
        port: u16,
    },
    /// Bilan d'une machine.
    HostObserved {
        /// Machine concernée.
        address: String,
        /// Conclusion tirée du bilan.
        reachability: String,
        /// Ports ouverts.
        open: u32,
        /// Ports fermés.
        closed: u32,
        /// Ports sans réponse.
        filtered: u32,
        /// Sondes injoignables.
        unreachable: u32,
        /// Sonde ICMP, absente si le TCP avait déjà répondu.
        icmp: Option<String>,
    },
    /// Système reconnu dans une bannière.
    OsIdentified {
        /// Machine concernée.
        address: String,
        /// Famille stable.
        family: String,
        /// Nom lisible.
        detail: String,
    },
    /// Avis du catalogue correspondant à une version observée.
    CveMatched {
        /// Machine concernée.
        address: String,
        /// Identifiant public.
        cve_id: String,
        /// Gravité.
        severity: String,
        /// Résumé, sans mode opératoire.
        summary: String,
    },
    /// Un nom d'hôte a été résolu.
    HostnameResolved {
        /// Machine concernée.
        address: String,
        /// Nom trouvé.
        hostname: String,
    },

    /// Une adresse MAC a été trouvée dans le cache de voisinage.
    MacResolved {
        /// Machine concernée.
        address: String,
        /// Adresse matérielle.
        mac: String,
        /// Constructeur, lorsque le préfixe est connu.
        vendor: Option<String>,
    },

    /// Un certificat TLS a été observé.
    CertificateObserved {
        /// Machine concernée.
        address: String,
        /// Port concerné.
        port: u16,
        /// Sujet du certificat.
        subject: String,
        /// `true` si le certificat est auto-signé.
        self_signed: bool,
        /// `true` si sa validité était dépassée.
        expired: bool,
    },

    /// Avancement.
    Progress {
        /// Sondes terminées.
        done: u64,
        /// Sondes prévues.
        total: u64,
    },
    /// Le scan est terminé.
    Finished {
        /// État final.
        state: String,
    },
}

impl ScanUpdate {
    /// Traduit un événement du moteur en mise à jour réseau.
    fn from_event(event: &EngineEvent) -> Self {
        match event {
            EngineEvent::Started {
                addresses,
                ports,
                probes,
            } => Self::Started {
                addresses: *addresses,
                ports: *ports,
                probes: *probes,
            },
            EngineEvent::PortOpen {
                address,
                port,
                latency,
                services,
            } => Self::PortOpen {
                address: address.to_string(),
                port: *port,
                latency_us: u64::try_from(latency.as_micros()).unwrap_or(u64::MAX),
                service: services
                    .iter()
                    .find(|evidence| evidence.source == recon_core::ServiceSource::Banner)
                    .map(|evidence| match (&evidence.product, &evidence.version) {
                        (Some(product), Some(version)) => {
                            format!("{} {product} {version}", evidence.name)
                        }
                        (Some(product), None) => format!("{} {product}", evidence.name),
                        _ => evidence.name.clone(),
                    }),
            },
            EngineEvent::ProbeFailed { address, port, .. } => Self::ProbeFailed {
                address: address.to_string(),
                port: *port,
            },
            EngineEvent::HostObserved {
                address,
                reachability,
                tally,
                icmp,
            } => Self::HostObserved {
                address: address.to_string(),
                reachability: reachability.as_str().to_owned(),
                open: tally.open,
                closed: tally.closed,
                filtered: tally.filtered,
                unreachable: tally.unreachable,
                icmp: icmp.map(recon_core::IcmpState::as_str).map(str::to_owned),
            },
            EngineEvent::OsIdentified {
                address,
                family,
                detail,
            } => Self::OsIdentified {
                address: address.to_string(),
                family: family.clone(),
                detail: detail.clone(),
            },
            EngineEvent::CveMatched {
                address,
                cve_id,
                severity,
                summary,
                ..
            } => Self::CveMatched {
                address: address.to_string(),
                cve_id: cve_id.clone(),
                severity: severity.clone(),
                summary: summary.clone(),
            },
            EngineEvent::HostnameResolved { address, hostname } => Self::HostnameResolved {
                address: address.to_string(),
                hostname: hostname.clone(),
            },
            EngineEvent::CertificateObserved {
                address,
                port,
                certificate,
            } => Self::CertificateObserved {
                address: address.to_string(),
                port: *port,
                subject: certificate.subject.clone(),
                self_signed: certificate.self_signed,
                expired: certificate.expired,
            },
            EngineEvent::MacResolved { address, mac } => Self::MacResolved {
                address: address.to_string(),
                mac: mac.clone(),
                vendor: recon_core::vendor_for_mac(mac).map(str::to_owned),
            },
            EngineEvent::Progress { done, total } => Self::Progress {
                done: *done,
                total: *total,
            },
            EngineEvent::Finished { outcome } => Self::Finished {
                state: match outcome {
                    recon_engine::ScanOutcome::Completed => "completed".to_owned(),
                    recon_engine::ScanOutcome::Cancelled => "cancelled".to_owned(),
                    recon_engine::ScanOutcome::ConsumerGone => "failed".to_owned(),
                },
            },
        }
    }
}

/// État d'un scan en cours, côté serveur.
#[derive(Debug)]
struct RunningScan {
    cancel: CancellationToken,
    updates: broadcast::Sender<ScanUpdate>,
}

/// Orchestre la création, l'exécution et l'annulation des scans.
#[derive(Debug, Clone)]
pub struct ScanManager {
    db: Database,
    policy: Arc<ScopePolicy>,
    engine: EngineConfig,
    slots: Arc<Semaphore>,
    running: Arc<Mutex<HashMap<String, RunningScan>>>,
}

/// Paramètres acceptés à la création d'un scan.
#[derive(Debug, Clone)]
pub struct StartScan {
    /// Cible demandée.
    pub target: String,
    /// Ports demandés.
    pub ports: String,
    /// Concurrence souhaitée, ou la valeur par défaut du serveur.
    pub concurrency: Option<usize>,
    /// Délai par connexion, ou la valeur par défaut du serveur.
    pub connect_timeout_ms: Option<u64>,
    /// Lire ce que les services annoncent spontanément.
    pub read_banners: Option<bool>,
    /// Chercher le nom d'hôte des machines détectées.
    pub resolve_hostnames: Option<bool>,
    /// Inspecter les certificats TLS.
    pub inspect_tls: Option<bool>,
}

impl ScanManager {
    /// Construit le gestionnaire.
    #[must_use]
    pub fn new(db: Database, policy: ScopePolicy, engine: EngineConfig) -> Self {
        Self {
            db,
            policy: Arc::new(policy),
            engine,
            slots: Arc::new(Semaphore::new(engine.max_concurrent_scans)),
            running: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Politique de périmètres appliquée.
    #[must_use]
    pub fn policy(&self) -> &ScopePolicy {
        &self.policy
    }

    /// Valide une demande, l'enregistre et lance son exécution.
    ///
    /// Renvoie l'identifiant public du scan créé.
    ///
    /// # Erreurs
    ///
    /// Échoue si la cible est refusée, si les paramètres sont invalides, si
    /// tous les créneaux sont occupés, ou si la persistance échoue.
    pub async fn start(&self, request: StartScan) -> Result<String, ApiError> {
        let target = request
            .target
            .parse()
            .map_err(|error: recon_core::CidrError| {
                ApiError::new(ErrorCode::ValidationFailed, error.to_string())
            })?;
        let ports = request
            .ports
            .parse()
            .map_err(|error: recon_core::PortSpecError| {
                ApiError::new(ErrorCode::ValidationFailed, error.to_string())
            })?;

        let concurrency = request
            .concurrency
            .unwrap_or(self.engine.default_concurrency);
        let timeout_ms = request
            .connect_timeout_ms
            .unwrap_or(self.engine.connect_timeout_ms);
        let rate = std::num::NonZeroU32::new(self.engine.connection_attempts_per_second);

        let plan = ScanPlan::authorize(
            &self.policy,
            self.engine.limits(),
            ScanRequest {
                target,
                ports,
                concurrency,
                connect_timeout: Duration::from_millis(timeout_ms),
                connection_attempts_per_second: rate,
                read_banners: request.read_banners.unwrap_or(self.engine.read_banners),
                banner_timeout_ms: self.engine.banner_timeout_ms,
                resolve_hostnames: request
                    .resolve_hostnames
                    .unwrap_or(self.engine.resolve_hostnames),
                dns_timeout_ms: self.engine.dns_timeout_ms,
                read_mac_addresses: self.engine.read_mac_addresses,
                inspect_tls: request.inspect_tls.unwrap_or(self.engine.inspect_tls),
            },
        )?;

        // Réserver avant l'écriture : une demande supplémentaire reçoit un
        // 429, sans créer une tâche `pending` qui attendrait sans borne.
        // Le permis est libéré automatiquement si l'insertion échoue.
        let permit = Arc::clone(&self.slots).try_acquire_owned().map_err(|_| {
            ApiError::new(
                ErrorCode::TooManyScans,
                "le nombre maximal de scans simultanés est atteint",
            )
        })?;

        let public_id = Uuid::new_v4().to_string();
        let scan_id = scans::create(
            self.db.pool(),
            &NewScan {
                public_id: public_id.clone(),
                scope_id: None,
                target_cidr: plan.target().to_string(),
                port_spec: plan.ports().to_string(),
                concurrency: i64::try_from(plan.concurrency()).unwrap_or(i64::MAX),
                connect_timeout_ms: i64::try_from(timeout_ms).unwrap_or(i64::MAX),
                rate_limit_cps: rate.map(|r| i64::from(r.get())),
                probes_total: i64::try_from(plan.probes()).unwrap_or(i64::MAX),
            },
        )
        .await?;

        let (updates, _) = broadcast::channel(1024);
        let cancel = CancellationToken::new();
        self.running.lock().await.insert(
            public_id.clone(),
            RunningScan {
                cancel: cancel.clone(),
                updates: updates.clone(),
            },
        );

        self.spawn(public_id.clone(), scan_id, plan, cancel, updates, permit);
        Ok(public_id)
    }

    /// Lance l'exécution en tâche de fond.
    fn spawn(
        &self,
        public_id: String,
        scan_id: ScanId,
        plan: ScanPlan,
        cancel: CancellationToken,
        updates: broadcast::Sender<ScanUpdate>,
        permit: OwnedSemaphorePermit,
    ) {
        let db = self.db.clone();
        let running = Arc::clone(&self.running);
        let subnet = plan.authorized_by().to_string();

        tokio::spawn(async move {
            // Le permis acquis à la création reste tenu jusqu'à la fin des
            // écritures. Une annulation ne peut plus attendre un créneau.
            let _permit = permit;

            let (engine_tx, mut engine_rx) = mpsc::channel::<EngineEvent>(512);
            let (store_tx, store_rx) = mpsc::channel::<EngineEvent>(512);

            // Dérivation : la persistance reçoit tout, la diffusion fait au
            // mieux. Un client SSE lent ne doit jamais ralentir le moteur.
            //
            // L'annonce de fin est retenue : elle n'est diffusée qu'une fois
            // l'état final enregistré, plus bas. Un client qui relit l'état
            // dès qu'il la reçoit — ce que fait l'interface — le trouve ainsi
            // à jour, au lieu d'un « en cours » qui ne serait plus jamais relu.
            let broadcaster = updates.clone();
            let tee = tokio::spawn(async move {
                while let Some(event) = engine_rx.recv().await {
                    if !matches!(event, EngineEvent::Finished { .. }) {
                        let _ = broadcaster.send(ScanUpdate::from_event(&event));
                    }
                    if store_tx.send(event).await.is_err() {
                        break;
                    }
                }
            });

            let engine = tokio::spawn(run_scan(plan, engine_tx, cancel));
            let persisted = persist_scan(&db, scan_id, &subnet, store_rx).await;
            if let Err(error) = engine.await {
                tracing::error!(%public_id, %error, "tâche du moteur interrompue");
            }
            if let Err(error) = tee.await {
                tracing::error!(%public_id, %error, "dérivation des événements interrompue");
            }

            // L'annonce de fin dérive du résultat *persisté*, jamais de la
            // seule intention du moteur. Une écriture échouée peut survenir
            // après son événement `Finished` (journal final, par exemple).
            let state = match persisted {
                Ok(recon_engine::ScanOutcome::Completed) => "completed",
                Ok(recon_engine::ScanOutcome::Cancelled) => "cancelled",
                Ok(recon_engine::ScanOutcome::ConsumerGone) => "failed",
                Err(error) => {
                    tracing::error!(%public_id, %error, "échec de la persistance du scan");
                    if let Err(mark_error) = scans::mark_finished(
                        db.pool(),
                        scan_id,
                        ScanState::Failed,
                        Some("storage_error"),
                        Some("échec de l'enregistrement des observations"),
                    )
                    .await
                    {
                        tracing::error!(%public_id, %mark_error, "état d'échec non persisté");
                    }
                    "failed"
                }
            };
            let _ = updates.send(ScanUpdate::Finished {
                state: state.to_owned(),
            });
            running.lock().await.remove(&public_id);
        });
    }

    /// Annule un scan admis, même avant le démarrage effectif du moteur.
    ///
    /// # Erreurs
    ///
    /// Renvoie un conflit si le scan n'est pas en cours : annuler quelque
    /// chose de terminé n'a pas de sens, et le signaler vaut mieux que de ne
    /// rien faire en silence.
    pub async fn cancel(&self, public_id: &str) -> Result<(), ApiError> {
        let running = self.running.lock().await;
        match running.get(public_id) {
            Some(scan) => {
                scan.cancel.cancel();
                Ok(())
            }
            None => Err(ApiError::new(
                ErrorCode::Conflict,
                "ce scan n'est pas en cours d'exécution",
            )),
        }
    }

    /// S'abonne aux mises à jour d'un scan en cours.
    ///
    /// Renvoie `None` si le scan est déjà terminé : l'appelant sert alors
    /// l'état final depuis la base plutôt que d'ouvrir un flux vide.
    pub async fn subscribe(&self, public_id: &str) -> Option<broadcast::Receiver<ScanUpdate>> {
        self.running
            .lock()
            .await
            .get(public_id)
            .map(|scan| scan.updates.subscribe())
    }

    /// Nombre de scans actuellement en cours.
    pub async fn running_count(&self) -> usize {
        self.running.lock().await.len()
    }

    /// Adresse de test : vérifie qu'une cible serait acceptée.
    ///
    /// # Erreurs
    ///
    /// Échoue si la cible est refusée.
    pub fn check_target(&self, target: IpAddr) -> Result<(), ApiError> {
        let block = recon_core::IpCidr::single(target);
        self.policy.authorize(block)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use recon_core::AuthorizedScope;
    use recon_storage::{Database, scans};

    use super::{ScanManager, StartScan};
    use crate::config::Config;
    use crate::error::ErrorCode;

    #[tokio::test]
    async fn a_full_scan_limit_rejects_without_creating_a_pending_scan() {
        let db = Database::open_in_memory().await.unwrap();
        let mut config = Config {
            scopes: vec![AuthorizedScope::new("127.0.0.0/8".parse().unwrap(), None)],
            ..Config::default()
        };
        config.engine.max_concurrent_scans = 1;
        let manager = ScanManager::new(db.clone(), config.scope_policy(), config.engine);
        let occupied = manager.slots.clone().acquire_owned().await.unwrap();

        let error = manager
            .start(StartScan {
                target: "127.0.0.1/32".to_owned(),
                ports: "1".to_owned(),
                concurrency: None,
                connect_timeout_ms: Some(200),
                read_banners: Some(false),
                resolve_hostnames: Some(false),
                inspect_tls: Some(false),
            })
            .await
            .unwrap_err();

        assert_eq!(error.code(), ErrorCode::TooManyScans);
        assert_eq!(
            error.into_response().status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert!(
            scans::list_recent(db.pool(), 10, 0)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(manager.running_count().await, 0);
        drop(occupied);
    }
}
