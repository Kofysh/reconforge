//! Points d'entrée REST et flux d'événements.

use std::convert::Infallible;

use axum::extract::{Path, Query, State};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::{Json, http::StatusCode, http::header};
use futures::Stream;
use recon_storage::assets::AssetId;
use recon_storage::{assets, comparison, scans, stats};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::error::{ApiError, ErrorCode};
use crate::manager::{ScanUpdate, StartScan};
use crate::state::AppState;

/// Nombre d'éléments par page par défaut.
const DEFAULT_PER_PAGE: i64 = 50;
/// Plafond du nombre d'éléments par page.
///
/// Sans ce plafond, `per_page=1000000` suffirait à épuiser la mémoire du
/// serveur depuis une simple requête GET.
const MAX_PER_PAGE: i64 = 200;

// ---------------------------------------------------------------------------
// Système
// ---------------------------------------------------------------------------

/// État du serveur.
#[derive(Debug, Serialize, ToSchema)]
pub struct HealthResponse {
    /// `"ok"` si le serveur et la base répondent.
    status: &'static str,
    /// Version du binaire.
    version: &'static str,
    /// `true` si la base a répondu.
    database: bool,
}

/// Vérifie que le serveur et sa base répondent.
#[utoipa::path(
    get, path = "/api/v1/health", tag = "system",
    responses((status = 200, description = "Serveur joignable", body = HealthResponse))
)]
pub async fn health(State(state): State<AppState>) -> Json<HealthResponse> {
    let database = assets::count(state.db.pool()).await.is_ok();
    Json(HealthResponse {
        status: if database { "ok" } else { "degraded" },
        version: env!("CARGO_PKG_VERSION"),
        database,
    })
}

/// Réglages effectifs du serveur.
#[derive(Debug, Serialize, ToSchema)]
pub struct SettingsResponse {
    /// Version du binaire.
    version: &'static str,
    /// Adresses admises pour un scan.
    max_addresses_per_scan: u64,
    /// Sondes admises pour un scan.
    max_probes_per_scan: u64,
    /// Concurrence appliquée par défaut.
    default_concurrency: usize,
    /// Plafond de concurrence.
    max_concurrency: usize,
    /// Délai par connexion, en millisecondes.
    connect_timeout_ms: u64,
    /// Tentatives de connexion par seconde.
    connection_attempts_per_second: u32,
    /// Scans simultanés admis.
    max_concurrent_scans: usize,
    /// `true` si un jeton est exigé.
    authentication_required: bool,
}

/// Expose les réglages du moteur, en lecture seule.
#[utoipa::path(
    get, path = "/api/v1/settings", tag = "system",
    responses((status = 200, description = "Réglages effectifs", body = SettingsResponse))
)]
pub async fn settings(State(state): State<AppState>) -> Json<SettingsResponse> {
    let engine = state.config.engine;
    Json(SettingsResponse {
        version: env!("CARGO_PKG_VERSION"),
        max_addresses_per_scan: engine.max_addresses_per_scan,
        max_probes_per_scan: engine.max_probes_per_scan,
        default_concurrency: engine.default_concurrency,
        max_concurrency: engine.max_concurrency,
        connect_timeout_ms: engine.connect_timeout_ms,
        connection_attempts_per_second: engine.connection_attempts_per_second,
        max_concurrent_scans: engine.max_concurrent_scans,
        authentication_required: state.config.token().is_some(),
    })
}

/// Un périmètre autorisé, tel qu'exposé.
#[derive(Debug, Serialize, ToSchema)]
pub struct ScopeView {
    /// Bloc couvert.
    cidr: String,
    /// Libellé.
    label: Option<String>,
    /// `true` si le périmètre est actif.
    enabled: bool,
}

/// Liste les périmètres autorisés.
///
/// **Lecture seule.** Aucun point d'entrée ne crée, ne modifie ni ne supprime
/// un périmètre : changer ce que ReconForge a le droit de sonder relève de
/// l'administration de la machine, pas d'une action d'interface.
#[utoipa::path(
    get, path = "/api/v1/scopes", tag = "scopes",
    responses((status = 200, description = "Périmètres autorisés", body = Vec<ScopeView>))
)]
pub async fn list_scopes(State(state): State<AppState>) -> Json<Vec<ScopeView>> {
    Json(
        state
            .manager
            .policy()
            .scopes()
            .iter()
            .map(|scope| ScopeView {
                cidr: scope.cidr.to_string(),
                label: scope.label.clone(),
                enabled: scope.enabled,
            })
            .collect(),
    )
}

// ---------------------------------------------------------------------------
// Statistiques
// ---------------------------------------------------------------------------

/// Compteurs du tableau de bord.
#[derive(Debug, Serialize, ToSchema)]
pub struct OverviewResponse {
    /// Actifs distincts jamais observés.
    total_assets: i64,
    /// Somme des ports ouverts dans le dernier bilan de chaque actif.
    open_ports: i64,
    /// Noms de services distincts identifiés.
    detected_services: i64,
    /// Scans terminés avec succès.
    completed_scans: i64,
    /// Scans en attente ou en cours.
    active_scans: i64,
    /// Scans en échec ou annulés.
    failed_scans: i64,
    /// Ports ouverts les plus répandus, du plus fréquent au moins fréquent.
    top_ports: Vec<PortFrequency>,
}

/// Nombre de machines exposant un port donné.
///
/// Un objet nommé plutôt qu'un tuple : la spécification décrit alors chaque
/// champ, et le client n'a pas à se souvenir de l'ordre des éléments.
#[derive(Debug, Serialize, ToSchema)]
pub struct PortFrequency {
    /// Numéro de port.
    port: i64,
    /// Machines dont le dernier bilan indique ce port ouvert.
    hosts: i64,
}

/// Renvoie les compteurs du tableau de bord.
#[utoipa::path(
    get, path = "/api/v1/stats/overview", tag = "stats",
    responses((status = 200, description = "Compteurs", body = OverviewResponse))
)]
pub async fn overview(State(state): State<AppState>) -> Result<Json<OverviewResponse>, ApiError> {
    let counts = stats::overview(state.db.pool()).await?;
    let top_ports = stats::top_open_ports(state.db.pool(), 10).await?;
    Ok(Json(OverviewResponse {
        total_assets: counts.total_assets,
        open_ports: counts.open_ports,
        detected_services: counts.detected_services,
        completed_scans: counts.completed_scans,
        active_scans: counts.active_scans,
        failed_scans: counts.failed_scans,
        top_ports: top_ports
            .into_iter()
            .map(|(port, hosts)| PortFrequency { port, hosts })
            .collect(),
    }))
}

// ---------------------------------------------------------------------------
// Scans
// ---------------------------------------------------------------------------

/// Demande de création d'un scan.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateScanRequest {
    /// Cible, en notation CIDR. Une adresse nue vaut `/32`.
    pub target: String,
    /// Ports, par exemple `22,80,443,8000-8100`.
    pub ports: String,
    /// Concurrence souhaitée. Le plafond du serveur reste prioritaire.
    #[serde(default)]
    pub concurrency: Option<usize>,
    /// Délai par connexion, en millisecondes.
    #[serde(default)]
    pub connect_timeout_ms: Option<u64>,
    /// Lire ce que les services annoncent spontanément.
    ///
    /// Strictement passif : aucune charge utile n'est émise. Reprend le
    /// réglage du serveur lorsque le champ est absent.
    #[serde(default)]
    pub read_banners: Option<bool>,
    /// Chercher le nom d'hôte des machines détectées.
    ///
    /// Reprend le réglage du serveur lorsque le champ est absent.
    #[serde(default)]
    pub resolve_hostnames: Option<bool>,
    /// Inspecter les certificats TLS des ports qui s'y prêtent.
    ///
    /// Contrairement au reste du scan, cette étape **émet** un `ClientHello` :
    /// une négociation TLS l'exige. Reprend le réglage du serveur lorsque le
    /// champ est absent.
    #[serde(default)]
    pub inspect_tls: Option<bool>,
}

/// Un scan, tel qu'exposé.
#[derive(Debug, Serialize, ToSchema)]
pub struct ScanView {
    /// Identifiant public.
    id: String,
    /// État courant.
    state: String,
    /// Cible.
    target: String,
    /// Ports demandés.
    ports: String,
    /// Date de création.
    created_at: String,
    /// Date de démarrage.
    started_at: Option<String>,
    /// Date de fin.
    finished_at: Option<String>,
    /// Sondes prévues.
    probes_total: i64,
    /// Sondes effectuées.
    probes_done: i64,
    /// Nature de l'échec, le cas échéant.
    error_kind: Option<String>,
}

impl From<scans::ScanRecord> for ScanView {
    fn from(record: scans::ScanRecord) -> Self {
        Self {
            id: record.public_id,
            state: record.state.as_str().to_owned(),
            target: record.target_cidr,
            ports: record.port_spec,
            created_at: record.created_at,
            started_at: record.started_at,
            finished_at: record.finished_at,
            probes_total: record.probes_total,
            probes_done: record.probes_done,
            error_kind: record.error_kind,
        }
    }
}

/// Crée un scan et lance son exécution.
#[utoipa::path(
    post, path = "/api/v1/scans", tag = "scans",
    request_body = CreateScanRequest,
    responses(
        (status = 201, description = "Scan créé", body = ScanView),
        (status = 400, description = "Paramètres invalides"),
        (status = 403, description = "Cible hors périmètre autorisé"),
        (status = 413, description = "Cible trop grande"),
        (status = 429, description = "Tous les créneaux de scan sont occupés"),
    )
)]
pub async fn create_scan(
    State(state): State<AppState>,
    Json(request): Json<CreateScanRequest>,
) -> Result<(StatusCode, Json<ScanView>), ApiError> {
    let public_id = state
        .manager
        .start(StartScan {
            target: request.target,
            ports: request.ports,
            concurrency: request.concurrency,
            connect_timeout_ms: request.connect_timeout_ms,
            read_banners: request.read_banners,
            resolve_hostnames: request.resolve_hostnames,
            inspect_tls: request.inspect_tls,
        })
        .await?;
    let record = scans::find_by_public_id(state.db.pool(), &public_id).await?;
    Ok((StatusCode::CREATED, Json(record.into())))
}

/// Paramètres de pagination.
///
/// `parameter_in = Query` est explicite : sans cette annotation, utoipa les
/// décrit comme des paramètres de chemin obligatoires, ce qui est faux et
/// induirait en erreur tout client généré depuis la spécification.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct Pagination {
    /// Page demandée, à partir de 1.
    #[serde(default)]
    pub page: Option<i64>,
    /// Éléments par page. Plafonné à 200.
    #[serde(default)]
    pub per_page: Option<i64>,
}

impl Pagination {
    /// Limite et décalage, bornés.
    fn bounds(&self) -> (i64, i64) {
        let per_page = self
            .per_page
            .unwrap_or(DEFAULT_PER_PAGE)
            .clamp(1, MAX_PER_PAGE);
        let page = self.page.unwrap_or(1).max(1);
        (per_page, (page - 1).saturating_mul(per_page))
    }
}

/// Liste les scans, du plus récent au plus ancien.
#[utoipa::path(
    get, path = "/api/v1/scans", tag = "scans",
    params(Pagination),
    responses((status = 200, description = "Scans", body = Vec<ScanView>))
)]
pub async fn list_scans(
    State(state): State<AppState>,
    Query(pagination): Query<Pagination>,
) -> Result<Json<Vec<ScanView>>, ApiError> {
    let (limit, offset) = pagination.bounds();
    let records = scans::list_recent(state.db.pool(), limit, offset).await?;
    Ok(Json(records.into_iter().map(Into::into).collect()))
}

/// Consulte un scan.
#[utoipa::path(
    get, path = "/api/v1/scans/{id}", tag = "scans",
    params(("id" = String, Path, description = "Identifiant public du scan")),
    responses(
        (status = 200, description = "Scan", body = ScanView),
        (status = 404, description = "Scan introuvable"),
    )
)]
pub async fn get_scan(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<ScanView>, ApiError> {
    let record = scans::find_by_public_id(state.db.pool(), &id).await?;
    Ok(Json(record.into()))
}

/// Annule un scan en cours.
///
/// Les observations déjà collectées sont conservées : une annulation ne
/// détruit pas ce qui a été découvert.
#[utoipa::path(
    post, path = "/api/v1/scans/{id}/cancel", tag = "scans",
    params(("id" = String, Path, description = "Identifiant public du scan")),
    responses(
        (status = 202, description = "Annulation demandée"),
        (status = 409, description = "Le scan n'est pas en cours"),
    )
)]
pub async fn cancel_scan(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    // Vérifier l'existence d'abord distingue « inconnu » de « déjà terminé ».
    scans::find_by_public_id(state.db.pool(), &id).await?;
    state.manager.cancel(&id).await?;
    Ok(StatusCode::ACCEPTED)
}

/// Diffuse la progression d'un scan en Server-Sent Events.
#[utoipa::path(
    get, path = "/api/v1/scans/{id}/events", tag = "scans",
    params(("id" = String, Path, description = "Identifiant public du scan")),
    responses(
        (status = 200, description = "Flux d'événements", content_type = "text/event-stream"),
        (status = 409, description = "Le scan n'est pas en cours"),
    )
)]
pub async fn scan_events(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    scans::find_by_public_id(state.db.pool(), &id).await?;
    let receiver = state.manager.subscribe(&id).await.ok_or_else(|| {
        ApiError::new(
            ErrorCode::Conflict,
            "ce scan est terminé : son état complet est disponible en REST",
        )
    })?;

    // `unfold` évite une dépendance supplémentaire pour adapter un canal de
    // diffusion en flux. Les pertes dues à un client lent sont ignorées :
    // l'état complet reste interrogeable en REST.
    let stream = futures::stream::unfold(receiver, |mut receiver| async move {
        loop {
            match receiver.recv().await {
                Ok(update) => return Some((event_for(&update), receiver)),
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
            }
        }
    });

    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

/// Sérialise une mise à jour en événement SSE.
fn event_for(update: &ScanUpdate) -> Result<Event, Infallible> {
    Ok(Event::default()
        .json_data(update)
        .unwrap_or_else(|_| Event::default().data("{}")))
}

/// Un actif apparu ou non revu entre deux scans.
#[derive(Debug, Serialize, ToSchema)]
pub struct AssetChangeView {
    /// Adresse concernée.
    address: String,
    /// Nom d'hôte, s'il est connu.
    hostname: Option<String>,
}

/// Un port dont l'état a changé entre deux scans.
#[derive(Debug, Serialize, ToSchema)]
pub struct PortChangeView {
    /// Machine concernée.
    address: String,
    /// Port concerné.
    port: i64,
}

/// Un service dont l'identification a changé entre deux scans.
#[derive(Debug, Serialize, ToSchema)]
pub struct ServiceChangeView {
    /// Machine concernée.
    address: String,
    /// Port concerné.
    port: i64,
    /// Ce qui était identifié auparavant.
    before: Option<String>,
    /// Ce qui est identifié maintenant.
    after: Option<String>,
}

/// Différences relevées entre deux scans.
#[derive(Debug, Serialize, ToSchema)]
pub struct ComparisonView {
    /// Identifiant du scan de référence.
    baseline: String,
    /// Identifiant du scan courant.
    current: String,
    /// Actifs vus maintenant et absents de la référence.
    new_assets: Vec<AssetChangeView>,
    /// Actifs présents dans la référence et **non revus**.
    ///
    /// Non revu ne veut pas dire supprimé : la machine peut être éteinte,
    /// filtrée, hors du périmètre comparé, ou n'avoir répondu sur aucun des
    /// ports sondés cette fois-ci.
    unseen_assets: Vec<AssetChangeView>,
    /// Ports ouverts maintenant et pas auparavant.
    opened_ports: Vec<PortChangeView>,
    /// Ports ouverts auparavant et non revus ouverts.
    closed_ports: Vec<PortChangeView>,
    /// Identifications de service ayant changé.
    service_changes: Vec<ServiceChangeView>,
    /// Nombre total de différences.
    total_changes: usize,
}

/// Compare deux scans.
///
/// Les deux scans peuvent avoir visé des cibles ou des ports différents : la
/// comparaison relève ce qui diffère entre leurs observations, sans supposer
/// qu'ils couvraient le même périmètre.
#[utoipa::path(
    get, path = "/api/v1/scans/{id}/compare/{baseline}", tag = "scans",
    params(
        ("id" = String, Path, description = "Scan courant"),
        ("baseline" = String, Path, description = "Scan de référence"),
    ),
    responses(
        (status = 200, description = "Différences relevées", body = ComparisonView),
        (status = 404, description = "Un des deux scans est introuvable"),
    )
)]
pub async fn compare_scans(
    State(state): State<AppState>,
    Path((id, baseline)): Path<(String, String)>,
) -> Result<Json<ComparisonView>, ApiError> {
    let current_scan = scans::find_by_public_id(state.db.pool(), &id).await?;
    let baseline_scan = scans::find_by_public_id(state.db.pool(), &baseline).await?;
    let diff = comparison::compare(state.db.pool(), baseline_scan.id, current_scan.id).await?;

    Ok(Json(ComparisonView {
        baseline,
        current: id,
        total_changes: diff.total_changes(),
        new_assets: diff
            .new_assets
            .into_iter()
            .map(|change| AssetChangeView {
                address: change.address,
                hostname: change.hostname,
            })
            .collect(),
        unseen_assets: diff
            .unseen_assets
            .into_iter()
            .map(|change| AssetChangeView {
                address: change.address,
                hostname: change.hostname,
            })
            .collect(),
        opened_ports: diff
            .opened_ports
            .into_iter()
            .map(|change| PortChangeView {
                address: change.address,
                port: change.port,
            })
            .collect(),
        closed_ports: diff
            .closed_ports
            .into_iter()
            .map(|change| PortChangeView {
                address: change.address,
                port: change.port,
            })
            .collect(),
        service_changes: diff
            .service_changes
            .into_iter()
            .map(|change| ServiceChangeView {
                address: change.address,
                port: change.port,
                before: change.before,
                after: change.after,
            })
            .collect(),
    }))
}

// ---------------------------------------------------------------------------
// Exports
// ---------------------------------------------------------------------------

/// Exporte l'inventaire au format CSV.
///
/// Les champs sont échappés selon la RFC 4180 : un nom d'hôte contenant une
/// virgule ou un guillemet ne doit pas pouvoir décaler les colonnes, ni être
/// interprété par un tableur comme une formule.
#[utoipa::path(
    get, path = "/api/v1/assets/export.csv", tag = "assets",
    responses((status = 200, description = "Inventaire au format CSV", content_type = "text/csv"))
)]
pub async fn export_assets_csv(State(state): State<AppState>) -> Result<Response, ApiError> {
    let records = assets::list_visible(state.db.pool(), MAX_EXPORT_ROWS, 0).await?;
    let mut body = String::from(
        "address,hostname,mac,scope,open_ports,first_seen,last_seen,os_family,os_detail,icmp_state,cve_ids\n",
    );
    for record in records {
        let cve_ids = record
            .cves
            .iter()
            .map(|cve| cve.cve_id.as_str())
            .collect::<Vec<_>>()
            .join(";");
        let row = [
            record.ip_text,
            record.hostname.unwrap_or_default(),
            record.mac.unwrap_or_default(),
            record.last_subnet.unwrap_or_default(),
            record.open_ports.to_string(),
            record.first_seen_at,
            record.last_seen_at,
            record.os_family.unwrap_or_default(),
            record.os_detail.unwrap_or_default(),
            record.icmp_state.unwrap_or_default(),
            cve_ids,
        ]
        .map(|field| csv_field(&field))
        .join(",");
        body.push_str(&row);
        body.push('\n');
    }

    Ok((
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"reconforge-assets.csv\"",
            ),
        ],
        body,
    )
        .into_response())
}

/// Nombre maximal de lignes exportées en une fois.
const MAX_EXPORT_ROWS: i64 = 10_000;

/// Échappe un champ CSV selon la RFC 4180.
///
/// Un champ commençant par `=`, `+`, `-` ou `@` est en outre préfixé d'une
/// apostrophe : sans cela, un tableur l'interpréterait comme une formule, et
/// une bannière de service malveillante deviendrait du code exécuté à
/// l'ouverture du fichier.
fn csv_field(value: &str) -> String {
    let dangerous = value.starts_with(['=', '+', '-', '@']);
    let needs_quotes = dangerous || value.contains([',', '"', '\n', '\r']);
    if !needs_quotes {
        return value.to_owned();
    }
    let escaped = value.replace('"', "\"\"");
    if dangerous {
        format!("\"'{escaped}\"")
    } else {
        format!("\"{escaped}\"")
    }
}

// ---------------------------------------------------------------------------
// Inventaire
// ---------------------------------------------------------------------------

/// Un actif, tel qu'exposé.
#[derive(Debug, Serialize, ToSchema)]
pub struct AssetView {
    /// Identifiant interne.
    id: i64,
    /// Adresse.
    address: String,
    /// Nom d'hôte, si résolu.
    hostname: Option<String>,
    /// Adresse MAC, si disponible.
    mac: Option<String>,
    /// Constructeur déduit du préfixe de l'adresse MAC.
    ///
    /// Déduit d'un registre partiel : une absence ne signifie pas que le
    /// constructeur est inconnu, seulement qu'il n'est pas dans la table.
    vendor: Option<String>,
    /// Périmètre de la dernière observation.
    subnet: Option<String>,
    /// Première observation.
    first_seen_at: String,
    /// Dernière observation.
    last_seen_at: String,
    /// Ports ouverts dans le dernier bilan de cet actif.
    open_ports: i64,
    /// Famille de système, si une bannière l'a nommée.
    os_family: Option<String>,
    /// Nom lisible du système.
    os_detail: Option<String>,
    /// Confiance de l'identification. `observed` lorsqu'elle existe.
    os_confidence: Option<String>,
    /// Dernière sonde ICMP : `reply`, `no_reply` ou `unavailable`.
    icmp_state: Option<String>,
    /// Avis du catalogue embarqué pour les versions observées.
    ///
    /// Catalogue incomplet. Une correspondance n'est pas un mode opératoire,
    /// et une absence n'est pas un blanc-seing.
    cves: Vec<CveView>,
}

/// Avis public rattaché à un actif.
#[derive(Debug, Serialize, ToSchema)]
pub struct CveView {
    /// Identifiant, par exemple `CVE-2024-6387`.
    cve_id: String,
    /// Gravité : `critical`, `high`, `medium` ou `low`.
    severity: String,
    /// Résumé, sans mode opératoire.
    summary: String,
    /// Logiciel observé.
    product: String,
    /// Version observée.
    version: String,
}

/// Liste l'inventaire, trié par adresse.
#[utoipa::path(
    get, path = "/api/v1/assets", tag = "assets",
    params(Pagination),
    responses((status = 200, description = "Actifs", body = Vec<AssetView>))
)]
pub async fn list_assets(
    State(state): State<AppState>,
    Query(pagination): Query<Pagination>,
) -> Result<Json<Vec<AssetView>>, ApiError> {
    let (limit, offset) = pagination.bounds();
    let records = assets::list(state.db.pool(), limit, offset).await?;
    Ok(Json(
        records
            .into_iter()
            .map(|record| AssetView {
                id: record.id.get(),
                address: record.ip_text,
                hostname: record.hostname,
                vendor: record
                    .mac
                    .as_deref()
                    .and_then(recon_core::vendor_for_mac)
                    .map(str::to_owned),
                mac: record.mac,
                subnet: record.last_subnet,
                first_seen_at: record.first_seen_at,
                last_seen_at: record.last_seen_at,
                open_ports: record.open_ports,
                os_family: record.os_family,
                os_detail: record.os_detail,
                os_confidence: record.os_confidence,
                icmp_state: record.icmp_state,
                cves: record
                    .cves
                    .into_iter()
                    .map(|cve| CveView {
                        cve_id: cve.cve_id,
                        severity: cve.severity,
                        summary: cve.summary,
                        product: cve.product,
                        version: cve.version,
                    })
                    .collect(),
            })
            .collect(),
    ))
}

/// Un service attribué à un port, tel qu'exposé.
#[derive(Debug, Serialize, ToSchema)]
pub struct ServiceView {
    /// D'où vient l'information : `port_guess`, `banner` ou `tls`.
    source: String,
    /// Poids de l'information : `assumed` ou `observed`.
    confidence: String,
    /// Nom du service.
    name: String,
    /// Logiciel identifié, lorsqu'il a pu être lu.
    product: Option<String>,
    /// Version identifiée, lorsqu'elle a pu être lue.
    version: Option<String>,
}

/// Un certificat TLS, tel qu'exposé.
#[derive(Debug, Serialize, ToSchema)]
pub struct CertificateView {
    /// Sujet du certificat.
    subject: String,
    /// Autorité émettrice.
    issuer: String,
    /// Début de validité.
    not_before: String,
    /// Fin de validité.
    not_after: String,
    /// Noms alternatifs déclarés.
    subject_alt_names: Vec<String>,
    /// Le sujet et l'émetteur coïncident.
    self_signed: bool,
    /// La validité était dépassée au moment de l'observation.
    expired: bool,
}

/// Un port observé, tel qu'exposé.
#[derive(Debug, Serialize, ToSchema)]
pub struct PortView {
    /// Numéro de port.
    port: i64,
    /// État observé.
    state: String,
    /// Latence mesurée, en microsecondes.
    latency_us: Option<i64>,
    /// Date de l'observation.
    observed_at: String,
    /// Services attribués à ce port, observations d'abord.
    services: Vec<ServiceView>,
    /// Certificat TLS présenté par ce port, le cas échéant.
    certificate: Option<CertificateView>,
}

/// Liste les ports observés pour un actif.
#[utoipa::path(
    get, path = "/api/v1/assets/{id}/ports", tag = "assets",
    params(("id" = i64, Path, description = "Identifiant de l'actif")),
    responses((status = 200, description = "Ports", body = Vec<PortView>))
)]
pub async fn asset_ports(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<Vec<PortView>>, ApiError> {
    let records = assets::ports_for(state.db.pool(), AssetId::from_raw(id)).await?;
    Ok(Json(
        records
            .into_iter()
            .map(|record| PortView {
                port: record.port,
                state: record.state.as_str().to_owned(),
                latency_us: record.latency_us,
                observed_at: record.observed_at,
                services: record
                    .services
                    .into_iter()
                    .map(|service| ServiceView {
                        source: service.source,
                        confidence: service.confidence,
                        name: service.name,
                        product: service.product,
                        version: service.version,
                    })
                    .collect(),
                certificate: record.certificate.map(|cert| CertificateView {
                    subject: cert.subject,
                    issuer: cert.issuer,
                    not_before: cert.not_before,
                    not_after: cert.not_after,
                    subject_alt_names: cert.subject_alt_names,
                    self_signed: cert.self_signed,
                    expired: cert.expired,
                }),
            })
            .collect(),
    ))
}

// ---------------------------------------------------------------------------
// Repli
// ---------------------------------------------------------------------------

/// Répond 404 en JSON pour toute route d'API inconnue.
///
/// Indispensable une fois le frontend servi par ce même serveur : sans cette
/// route, le repli SPA renverrait du HTML avec un code 200 pour un appel
/// d'API erroné, ce qui est très désagréable à déboguer côté client.
pub async fn api_not_found() -> ApiError {
    ApiError::new(ErrorCode::NotFound, "ce point d'entrée n'existe pas")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plain_field_is_left_alone() {
        assert_eq!(csv_field("192.168.1.1"), "192.168.1.1");
        assert_eq!(csv_field(""), "");
    }

    /// Un champ contenant un séparateur doit être entouré de guillemets,
    /// faute de quoi il décalerait toutes les colonnes suivantes.
    #[test]
    fn separators_and_quotes_are_escaped() {
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("il a dit \"non\""), "\"il a dit \"\"non\"\"\"");
        assert_eq!(csv_field("ligne1\nligne2"), "\"ligne1\nligne2\"");
    }

    /// Un champ commençant par `=`, `+`, `-` ou `@` serait interprété comme une
    /// formule par un tableur. Une bannière de service malveillante
    /// deviendrait alors du code exécuté à l'ouverture du fichier.
    #[test]
    fn spreadsheet_formulas_are_neutralised() {
        for dangerous in ["=1+1", "+1234", "-5", "@SUM(A1)", "=cmd|'/c calc'!A1"] {
            let escaped = csv_field(dangerous);
            assert!(
                escaped.starts_with("\"'"),
                "{dangerous} devait être neutralisé, obtenu {escaped}"
            );
        }
    }

    #[test]
    fn pagination_bounds_are_clamped() {
        let huge = Pagination {
            page: Some(1),
            per_page: Some(1_000_000),
        };
        assert_eq!(huge.bounds().0, MAX_PER_PAGE);

        let negative = Pagination {
            page: Some(-5),
            per_page: Some(-5),
        };
        let (limit, offset) = negative.bounds();
        assert_eq!(limit, 1);
        assert_eq!(offset, 0, "le décalage ne doit jamais être négatif");

        let absent = Pagination {
            page: None,
            per_page: None,
        };
        assert_eq!(absent.bounds(), (DEFAULT_PER_PAGE, 0));
    }
}
