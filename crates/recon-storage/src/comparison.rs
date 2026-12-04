//! Comparaison de deux scans.
//!
//! # Ce qu'une différence signifie, et ce qu'elle ne signifie pas
//!
//! Un actif présent dans le scan de référence et absent du scan courant n'a
//! pas « disparu » : il n'a **pas été revu**. Il peut être éteint, filtré,
//! hors du périmètre comparé, ou simplement n'avoir répondu sur aucun des
//! ports sondés cette fois-ci. Les deux scans peuvent d'ailleurs ne pas avoir
//! visé la même cible ni les mêmes ports.
//!
//! Le vocabulaire de ce module reflète cette prudence : on parle de ce qui
//! n'a pas été revu, jamais de ce qui aurait été supprimé.

use std::collections::{BTreeMap, BTreeSet};

use sqlx::SqlitePool;

use crate::error::StorageError;
use crate::scans::ScanId;

/// Un actif apparu ou non revu entre deux scans.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetChange {
    /// Adresse concernée.
    pub address: String,
    /// Nom d'hôte, s'il est connu.
    pub hostname: Option<String>,
}

/// Un port dont l'état a changé entre deux scans.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortChange {
    /// Machine concernée.
    pub address: String,
    /// Port concerné.
    pub port: i64,
}

/// Un service dont l'identification a changé entre deux scans.
///
/// Seules les identifications **observées** sont comparées : un changement de
/// déduction d'après le port n'aurait aucun sens, puisque la table des
/// services usuels ne change pas d'un scan à l'autre.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceChange {
    /// Machine concernée.
    pub address: String,
    /// Port concerné.
    pub port: i64,
    /// Ce qui était identifié dans le scan de référence.
    pub before: Option<String>,
    /// Ce qui est identifié dans le scan courant.
    pub after: Option<String>,
}

/// Résultat d'une comparaison.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanComparison {
    /// Actifs vus dans le scan courant et absents du scan de référence.
    pub new_assets: Vec<AssetChange>,
    /// Actifs vus dans le scan de référence et non revus.
    pub unseen_assets: Vec<AssetChange>,
    /// Ports ouverts dans le scan courant et non dans le scan de référence.
    pub opened_ports: Vec<PortChange>,
    /// Ports ouverts dans le scan de référence et non revus ouverts.
    pub closed_ports: Vec<PortChange>,
    /// Identifications de service ayant changé.
    pub service_changes: Vec<ServiceChange>,
}

impl ScanComparison {
    /// Indique si les deux scans ont produit exactement les mêmes constats.
    #[must_use]
    pub fn is_unchanged(&self) -> bool {
        self.new_assets.is_empty()
            && self.unseen_assets.is_empty()
            && self.opened_ports.is_empty()
            && self.closed_ports.is_empty()
            && self.service_changes.is_empty()
    }

    /// Nombre total de différences relevées.
    #[must_use]
    pub fn total_changes(&self) -> usize {
        self.new_assets.len()
            + self.unseen_assets.len()
            + self.opened_ports.len()
            + self.closed_ports.len()
            + self.service_changes.len()
    }
}

/// Actifs observés par un scan, indexés par adresse.
async fn assets_of(
    pool: &SqlitePool,
    scan: ScanId,
) -> Result<BTreeMap<String, Option<String>>, StorageError> {
    let raw = scan.get();
    let rows = sqlx::query!(
        r#"SELECT DISTINCT a.ip_text, a.hostname
             FROM asset_observations o
             JOIN assets a ON a.id = o.asset_id
            WHERE o.scan_id = ?"#,
        raw
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| (row.ip_text, row.hostname))
        .collect())
}

/// Ports ouverts observés par un scan.
async fn open_ports_of(
    pool: &SqlitePool,
    scan: ScanId,
) -> Result<BTreeSet<(String, i64)>, StorageError> {
    let raw = scan.get();
    let rows = sqlx::query!(
        r#"SELECT a.ip_text, p.port
             FROM port_observations p
             JOIN assets a ON a.id = p.asset_id
            WHERE p.scan_id = ? AND p.state = 'open'"#,
        raw
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| (row.ip_text, row.port))
        .collect())
}

/// Services réellement identifiés par un scan, indexés par (adresse, port).
async fn observed_services_of(
    pool: &SqlitePool,
    scan: ScanId,
) -> Result<BTreeMap<(String, i64), String>, StorageError> {
    let raw = scan.get();
    let rows = sqlx::query!(
        r#"SELECT a.ip_text, p.port, s.name, s.product, s.version
             FROM service_observations s
             JOIN port_observations p ON p.id = s.port_observation_id
             JOIN assets a ON a.id = p.asset_id
            WHERE p.scan_id = ? AND s.confidence = 'observed'"#,
        raw
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| {
            let label = [Some(row.name), row.product, row.version]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(" ");
            ((row.ip_text, row.port), label)
        })
        .collect())
}

/// Compare deux scans et relève ce qui a changé.
///
/// # Erreurs
///
/// Échoue si une lecture échoue.
pub async fn compare(
    pool: &SqlitePool,
    baseline: ScanId,
    current: ScanId,
) -> Result<ScanComparison, StorageError> {
    let (before_assets, after_assets) = (
        assets_of(pool, baseline).await?,
        assets_of(pool, current).await?,
    );
    let (before_ports, after_ports) = (
        open_ports_of(pool, baseline).await?,
        open_ports_of(pool, current).await?,
    );
    let (before_services, after_services) = (
        observed_services_of(pool, baseline).await?,
        observed_services_of(pool, current).await?,
    );

    let new_assets = after_assets
        .iter()
        .filter(|(address, _)| !before_assets.contains_key(*address))
        .map(|(address, hostname)| AssetChange {
            address: address.clone(),
            hostname: hostname.clone(),
        })
        .collect();

    let unseen_assets = before_assets
        .iter()
        .filter(|(address, _)| !after_assets.contains_key(*address))
        .map(|(address, hostname)| AssetChange {
            address: address.clone(),
            hostname: hostname.clone(),
        })
        .collect();

    let opened_ports = after_ports
        .difference(&before_ports)
        .map(|(address, port)| PortChange {
            address: address.clone(),
            port: *port,
        })
        .collect();

    let closed_ports = before_ports
        .difference(&after_ports)
        .map(|(address, port)| PortChange {
            address: address.clone(),
            port: *port,
        })
        .collect();

    // Un service n'apparaît comme « changé » que si les deux scans l'ont
    // réellement observé et ont lu autre chose. Une identification qui
    // apparaît ou disparaît relève d'un port ouvert ou fermé, déjà signalé.
    let service_changes = before_services
        .iter()
        .filter_map(|((address, port), before)| {
            let after = after_services.get(&(address.clone(), *port))?;
            (after != before).then(|| ServiceChange {
                address: address.clone(),
                port: *port,
                before: Some(before.clone()),
                after: Some(after.clone()),
            })
        })
        .collect();

    Ok(ScanComparison {
        new_assets,
        unseen_assets,
        opened_ports,
        closed_ports,
        service_changes,
    })
}
