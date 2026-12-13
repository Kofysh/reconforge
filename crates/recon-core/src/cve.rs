//! Rapprochement entre une version observée et un catalogue embarqué.
//!
//! Le catalogue est volontairement court et figé. Il ne télécharge rien : un
//! réseau de laboratoire isolé doit pouvoir s'en servir. Il est incomplet par
//! construction. Une correspondance signale qu'une version publiquement
//! documentée est associée à un avis. Elle ne décrit pas comment l'exploiter,
//! et une absence de correspondance ne signifie pas que le logiciel est sain.
//!
//! Seule une version **lue** doit être soumise ici. Une déduction d'après le
//! numéro de port n'a pas de version, et ne doit pas produire d'avis.

/// Avis correspondant à une version observée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CveMatch {
    /// Identifiant public, par exemple `CVE-2024-6387`.
    pub id: &'static str,
    /// Gravité stable : `critical`, `high`, `medium` ou `low`.
    pub severity: &'static str,
    /// Ce que l'avis change pour l'opérateur, sans mode opératoire.
    pub summary: &'static str,
}

#[derive(Clone, Copy)]
struct SoftVersion {
    major: u32,
    minor: u32,
    patch: u32,
    revision: u32,
}

impl PartialEq for SoftVersion {
    fn eq(&self, other: &Self) -> bool {
        (self.major, self.minor, self.patch, self.revision)
            == (other.major, other.minor, other.patch, other.revision)
    }
}

impl PartialOrd for SoftVersion {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Eq for SoftVersion {}

impl Ord for SoftVersion {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.major, self.minor, self.patch, self.revision).cmp(&(
            other.major,
            other.minor,
            other.patch,
            other.revision,
        ))
    }
}

struct Rule {
    product: &'static str,
    /// Borne basse, inclusive.
    min: SoftVersion,
    /// Borne haute, exclusive.
    max: SoftVersion,
    matched: CveMatch,
}

/// Cherche les avis du catalogue qui couvrent ce produit et cette version.
///
/// Un produit inconnu ou une version illisible donnent une liste vide, jamais
/// une erreur : l'absence d'avis n'est pas un échec du scan.
#[must_use]
pub fn correlate(product: &str, version: &str) -> Vec<CveMatch> {
    let Some(parsed) = parse_version(version) else {
        return Vec::new();
    };
    CATALOG
        .iter()
        .filter(|rule| {
            rule.product.eq_ignore_ascii_case(product) && parsed >= rule.min && parsed < rule.max
        })
        .map(|rule| rule.matched.clone())
        .collect()
}

fn version(major: u32, minor: u32, patch: u32, revision: u32) -> SoftVersion {
    SoftVersion {
        major,
        minor,
        patch,
        revision,
    }
}

fn parse_version(raw: &str) -> Option<SoftVersion> {
    let mut parts = [0_u32; 4];
    let mut slot = 0_usize;
    let mut accumulator: Option<u32> = None;
    let mut saw_digit = false;

    for byte in raw.trim().bytes() {
        if byte.is_ascii_digit() {
            let digit = u32::from(byte - b'0');
            accumulator = Some(
                accumulator
                    .unwrap_or(0)
                    .saturating_mul(10)
                    .saturating_add(digit),
            );
            saw_digit = true;
            continue;
        }
        if byte == b'.' || byte == b'p' || byte == b'P' {
            parts[slot] = accumulator.take()?;
            slot = if byte == b'.' {
                slot.saturating_add(1).min(2)
            } else {
                3
            };
            continue;
        }
        break;
    }

    if let Some(last) = accumulator {
        parts[slot] = last;
    } else if !saw_digit {
        return None;
    }

    Some(version(parts[0], parts[1], parts[2], parts[3]))
}

const CATALOG: &[Rule] = &[
    Rule {
        product: "OpenSSH",
        min: SoftVersion {
            major: 8,
            minor: 5,
            patch: 0,
            revision: 1,
        },
        max: SoftVersion {
            major: 9,
            minor: 8,
            patch: 0,
            revision: 1,
        },
        matched: CveMatch {
            id: "CVE-2024-6387",
            severity: "critical",
            summary: "Course dans le gestionnaire de signal de sshd, sur Linux \
                      avec la glibc. Une exécution de code à distance a été \
                      publiée pour certaines de ces versions. La correction \
                      est une mise à jour d'OpenSSH, au moins 9.8p1.",
        },
    },
    Rule {
        product: "OpenSSH",
        min: SoftVersion {
            major: 0,
            minor: 0,
            patch: 0,
            revision: 0,
        },
        max: SoftVersion {
            major: 9,
            minor: 3,
            patch: 0,
            revision: 2,
        },
        matched: CveMatch {
            id: "CVE-2023-38408",
            severity: "high",
            summary: "Le transfert de l'agent SSH peut mener à une exécution \
                      de code lorsque cette fonction est utilisée. La \
                      correction est une mise à jour d'OpenSSH, au moins 9.3p2.",
        },
    },
    Rule {
        product: "OpenSSH",
        min: SoftVersion {
            major: 0,
            minor: 0,
            patch: 0,
            revision: 0,
        },
        max: SoftVersion {
            major: 7,
            minor: 7,
            patch: 0,
            revision: 0,
        },
        matched: CveMatch {
            id: "CVE-2018-15473",
            severity: "medium",
            summary: "Un client peut distinguer les noms de comptes qui \
                      existent de ceux qui n'existent pas. La correction est \
                      une mise à jour d'OpenSSH, au moins 7.7.",
        },
    },
    Rule {
        product: "vsFTPd",
        min: SoftVersion {
            major: 2,
            minor: 3,
            patch: 4,
            revision: 0,
        },
        max: SoftVersion {
            major: 2,
            minor: 3,
            patch: 4,
            revision: 1,
        },
        matched: CveMatch {
            id: "CVE-2011-2523",
            severity: "critical",
            summary: "Cette version précise contient une porte dérobée \
                      publique. Elle ne doit pas rester en service : il faut \
                      la retirer et la remplacer. Aucun mode opératoire n'est \
                      fourni ici.",
        },
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_affected_openssh_matches_the_published_advisories() {
        let matches = correlate("OpenSSH", "8.9p1");
        let ids: Vec<_> = matches.iter().map(|item| item.id).collect();
        assert!(ids.contains(&"CVE-2024-6387"));
        assert!(ids.contains(&"CVE-2023-38408"));
        assert!(!ids.contains(&"CVE-2018-15473"));
    }

    #[test]
    fn a_patched_openssh_does_not_match_the_regresshion_advisory() {
        let matches = correlate("OpenSSH", "9.8p1");
        assert!(matches.iter().all(|item| item.id != "CVE-2024-6387"));
    }

    #[test]
    fn the_vsftpd_backdoor_matches_only_that_version() {
        assert_eq!(correlate("vsFTPd", "2.3.4")[0].id, "CVE-2011-2523");
        assert!(correlate("vsFTPd", "3.0.5").is_empty());
    }

    #[test]
    fn an_unknown_product_or_an_unreadable_version_matches_nothing() {
        assert!(correlate("nginx", "1.24.0").is_empty());
        assert!(correlate("OpenSSH", "portable").is_empty());
    }

    #[test]
    fn versions_order_the_patch_letter_after_the_numbers() {
        let older = parse_version("9.3p1").unwrap();
        let fixed = parse_version("9.3p2").unwrap();
        let plain = parse_version("2.3.4").unwrap();
        assert!(older < fixed);
        assert_eq!((plain.major, plain.minor, plain.patch), (2, 3, 4));
    }
}
