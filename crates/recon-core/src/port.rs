//! Spécification des ports à sonder.
//!
//! Accepte la notation usuelle `22,80,443,8000-8100`, et la normalise : les
//! intervalles sont triés puis fusionnés. Un port donné n'est donc jamais
//! sondé deux fois, même si l'utilisateur l'a mentionné plusieurs fois ou
//! dans des intervalles qui se recouvrent.

use std::fmt;
use std::ops::RangeInclusive;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Erreurs d'analyse d'une spécification de ports.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PortSpecError {
    /// Chaîne vide, ou ne contenant que des séparateurs.
    #[error("la spécification de ports est vide")]
    Empty,

    /// Un élément n'est pas un entier valide.
    #[error("port invalide : {input}")]
    InvalidPort {
        /// Texte fourni.
        input: String,
    },

    /// Le port 0 est refusé : il ne désigne aucun service joignable.
    #[error("le port 0 n'est pas une cible valide")]
    ZeroPort,

    /// Intervalle dont la borne basse dépasse la borne haute.
    #[error("intervalle inversé : {start}-{end}")]
    InvertedRange {
        /// Borne basse fournie.
        start: u16,
        /// Borne haute fournie.
        end: u16,
    },

    /// Intervalle mal formé, par exemple `80-` ou `1-2-3`.
    #[error("intervalle mal formé : {input}")]
    MalformedRange {
        /// Texte fourni.
        input: String,
    },

    /// La spécification couvre plus de ports que la limite admise.
    #[error("la spécification couvre {requested} ports, au-delà de la limite de {limit}")]
    TooManyPorts {
        /// Nombre de ports couverts.
        requested: u32,
        /// Limite configurée.
        limit: u32,
    },
}

/// Ensemble de ports normalisé : trié, fusionné, sans doublon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PortSpec {
    ranges: Vec<RangeInclusive<u16>>,
}

impl PortSpec {
    /// Les cent ports les plus couramment ouverts, comme profil par défaut.
    ///
    /// Liste établie à partir des services usuels ; elle n'a aucune prétention
    /// statistique et sert uniquement de point de départ commode.
    #[must_use]
    pub fn top_100() -> Self {
        const PORTS: [u16; 100] = [
            7, 20, 21, 22, 23, 25, 26, 53, 67, 68, 69, 79, 80, 81, 88, 106, 110, 111, 113, 119,
            123, 135, 137, 138, 139, 143, 161, 162, 179, 199, 389, 427, 443, 444, 445, 465, 513,
            514, 515, 543, 544, 548, 554, 587, 631, 636, 646, 873, 990, 993, 995, 1025, 1026, 1027,
            1194, 1433, 1434, 1521, 1723, 1900, 2000, 2049, 2121, 2375, 2376, 3000, 3128, 3268,
            3306, 3389, 3690, 4444, 4567, 5000, 5060, 5432, 5555, 5601, 5666, 5672, 5900, 5984,
            6000, 6379, 6667, 7001, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 9090, 9200,
            9300, 10000, 11211, 27017,
        ];
        Self::from_ports(PORTS.iter().copied())
    }

    /// Construit une spécification à partir d'une suite de ports.
    ///
    /// Le port 0 est ignoré : cette fonction ne faillit pas, contrairement à
    /// [`PortSpec::from_str`] qui signale explicitement l'erreur de saisie.
    #[must_use]
    pub fn from_ports<I: IntoIterator<Item = u16>>(ports: I) -> Self {
        let mut ranges: Vec<_> = ports
            .into_iter()
            .filter(|p| *p != 0)
            .map(|p| p..=p)
            .collect();
        Self::normalize(&mut ranges);
        Self { ranges }
    }

    /// Trie puis fusionne les intervalles adjacents ou recouvrants.
    fn normalize(ranges: &mut Vec<RangeInclusive<u16>>) {
        ranges.sort_by_key(|r| (*r.start(), *r.end()));
        let mut merged: Vec<RangeInclusive<u16>> = Vec::with_capacity(ranges.len());
        for range in ranges.drain(..) {
            match merged.last_mut() {
                // Recouvrement, ou adjacence (80-81 et 82-83 donnent 80-83).
                Some(last) if *range.start() <= last.end().saturating_add(1) => {
                    if range.end() > last.end() {
                        *last = *last.start()..=*range.end();
                    }
                }
                _ => merged.push(range),
            }
        }
        *ranges = merged;
    }

    /// Nombre total de ports couverts.
    ///
    /// Le type de retour est un `u32` : un `1-65535` en compte 65 535, ce qui
    /// tient dans un `u32` mais pas dans un `u16`.
    #[must_use]
    pub fn count(&self) -> u32 {
        self.ranges
            .iter()
            .map(|r| u32::from(*r.end() - *r.start()) + 1)
            .sum()
    }

    /// Indique si la spécification est vide.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Énumère les ports, en ordre croissant, sans doublon.
    pub fn ports(&self) -> impl Iterator<Item = u16> + Clone + '_ {
        self.ranges.iter().flat_map(|r| r.clone())
    }

    /// Vérifie que la spécification ne dépasse pas la limite admise.
    ///
    /// # Erreurs
    ///
    /// Renvoie [`PortSpecError::TooManyPorts`] au-delà de `limit`.
    pub fn ensure_within(&self, limit: u32) -> Result<(), PortSpecError> {
        let requested = self.count();
        if requested > limit {
            return Err(PortSpecError::TooManyPorts { requested, limit });
        }
        Ok(())
    }
}

impl FromStr for PortSpec {
    type Err = PortSpecError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut ranges = Vec::new();
        for item in s.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let range = if let Some((start, end)) = item.split_once('-') {
                let start = parse_port(start.trim(), item)?;
                let end = parse_port(end.trim(), item)?;
                if start > end {
                    return Err(PortSpecError::InvertedRange { start, end });
                }
                start..=end
            } else {
                let port = parse_port(item, item)?;
                port..=port
            };
            ranges.push(range);
        }
        if ranges.is_empty() {
            return Err(PortSpecError::Empty);
        }
        Self::normalize(&mut ranges);
        Ok(Self { ranges })
    }
}

/// Analyse un port isolé, en distinguant les causes de refus.
fn parse_port(text: &str, context: &str) -> Result<u16, PortSpecError> {
    if text.is_empty() {
        return Err(PortSpecError::MalformedRange {
            input: context.to_owned(),
        });
    }
    let port = text
        .parse::<u16>()
        .map_err(|_| PortSpecError::InvalidPort {
            input: text.to_owned(),
        })?;
    if port == 0 {
        return Err(PortSpecError::ZeroPort);
    }
    Ok(port)
}

impl fmt::Display for PortSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        for range in &self.ranges {
            if !first {
                f.write_str(",")?;
            }
            first = false;
            if range.start() == range.end() {
                write!(f, "{}", range.start())?;
            } else {
                write!(f, "{}-{}", range.start(), range.end())?;
            }
        }
        Ok(())
    }
}

impl TryFrom<String> for PortSpec {
    type Error = PortSpecError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<PortSpec> for String {
    fn from(value: PortSpec) -> Self {
        value.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(s: &str) -> PortSpec {
        s.parse().unwrap()
    }

    #[test]
    fn parses_a_single_port() {
        let s = spec("22");
        assert_eq!(s.count(), 1);
        assert_eq!(s.ports().collect::<Vec<_>>(), vec![22]);
    }

    #[test]
    fn parses_a_list_and_sorts_it() {
        let s = spec("443,22,80");
        assert_eq!(s.ports().collect::<Vec<_>>(), vec![22, 80, 443]);
        assert_eq!(s.to_string(), "22,80,443");
    }

    #[test]
    fn parses_a_range() {
        let s = spec("8000-8003");
        assert_eq!(s.count(), 4);
        assert_eq!(s.ports().collect::<Vec<_>>(), vec![8000, 8001, 8002, 8003]);
    }

    /// Un port mentionné deux fois ne doit être sondé qu'une seule fois :
    /// sinon la progression annoncée serait fausse et le travail dupliqué.
    #[test]
    fn duplicates_are_removed() {
        let s = spec("80,80,80");
        assert_eq!(s.count(), 1);
        assert_eq!(s.ports().collect::<Vec<_>>(), vec![80]);
    }

    #[test]
    fn overlapping_ranges_are_merged() {
        let s = spec("80-100,90-110");
        assert_eq!(s.count(), 31);
        assert_eq!(s.to_string(), "80-110");
    }

    /// Deux intervalles qui se touchent sans se recouvrir doivent fusionner :
    /// 80-81 et 82-83 décrivent exactement 80-83.
    #[test]
    fn adjacent_ranges_are_merged() {
        assert_eq!(spec("80-81,82-83").to_string(), "80-83");
    }

    #[test]
    fn a_port_inside_a_range_is_absorbed() {
        let s = spec("8000-8100,8050");
        assert_eq!(s.count(), 101);
        assert_eq!(s.to_string(), "8000-8100");
    }

    #[test]
    fn the_full_range_is_counted_without_overflow() {
        let s = spec("1-65535");
        assert_eq!(s.count(), 65_535);
    }

    #[test]
    fn whitespace_and_empty_items_are_tolerated() {
        assert_eq!(spec(" 22 , 80 ,, 443 ").to_string(), "22,80,443");
    }

    #[test]
    fn malformed_input_is_rejected_with_a_specific_cause() {
        use PortSpecError as E;
        assert_eq!("".parse::<PortSpec>().unwrap_err(), E::Empty);
        assert_eq!(",,,".parse::<PortSpec>().unwrap_err(), E::Empty);
        assert_eq!("0".parse::<PortSpec>().unwrap_err(), E::ZeroPort);
        assert_eq!("1-0".parse::<PortSpec>().unwrap_err(), E::ZeroPort);
        assert_eq!(
            "100-50".parse::<PortSpec>().unwrap_err(),
            E::InvertedRange {
                start: 100,
                end: 50
            }
        );
        assert!(matches!(
            "70000".parse::<PortSpec>().unwrap_err(),
            E::InvalidPort { .. }
        ));
        assert!(matches!(
            "abc".parse::<PortSpec>().unwrap_err(),
            E::InvalidPort { .. }
        ));
        assert!(matches!(
            "80-".parse::<PortSpec>().unwrap_err(),
            E::MalformedRange { .. }
        ));
    }

    #[test]
    fn the_size_limit_is_enforced() {
        let s = spec("1-1000");
        assert!(s.ensure_within(1000).is_ok());
        assert_eq!(
            s.ensure_within(999).unwrap_err(),
            PortSpecError::TooManyPorts {
                requested: 1000,
                limit: 999
            }
        );
    }

    #[test]
    fn the_default_profile_holds_a_hundred_distinct_ports() {
        let s = PortSpec::top_100();
        assert_eq!(s.ports().count(), 100, "la liste contient un doublon");
        assert!(s.ports().any(|p| p == 22));
        assert!(s.ports().any(|p| p == 443));
    }

    #[test]
    fn display_round_trips_through_parsing() {
        for text in ["22", "22,80,443", "8000-8100", "22,80-90,443"] {
            assert_eq!(spec(text).to_string(), text);
        }
    }

    #[test]
    fn serde_uses_the_textual_form() {
        let s = spec("22,80,443");
        let json = serde_json::to_string(&s).unwrap();
        assert_eq!(json, "\"22,80,443\"");
        assert_eq!(serde_json::from_str::<PortSpec>(&json).unwrap(), s);
    }
}
