use std::collections::HashSet;

use super::vulnerability::PackageVulnerabilities;

/// Normalizes a vulnerability ID for case-insensitive matching and storage.
pub(crate) fn normalize_vulnerability_id(id: &str) -> String {
    id.trim().to_ascii_uppercase()
}

/// A single entry in a vulnerability baseline: a (package, version, vulnerability_id) tuple.
/// Vulnerability IDs are stored and compared case-insensitively.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BaselineEntry {
    pub package: String,
    pub version: String,
    pub id: String,
}

/// A set of previously-accepted vulnerability findings.
///
/// A finding is suppressed only when all three fields — package name, version,
/// and vulnerability ID — match exactly. Bumping the package version makes its
/// previously-baselined findings count as new.
///
/// Name matching uses the package name exactly as it appears in
/// `PackageVulnerabilities` (no PEP 503 normalization in v1).
#[derive(Debug, Clone)]
pub struct VulnerabilityBaseline {
    entries: HashSet<BaselineEntry>,
}

impl VulnerabilityBaseline {
    pub fn new() -> Self {
        Self {
            entries: HashSet::new(),
        }
    }

    pub fn from_entries(entries: impl IntoIterator<Item = BaselineEntry>) -> Self {
        Self {
            entries: entries
                .into_iter()
                .map(|mut entry| {
                    entry.id = normalize_vulnerability_id(&entry.id);
                    entry
                })
                .collect(),
        }
    }

    /// Returns a baseline with all entries from both baselines.
    ///
    /// Used by `--update-baseline` to keep existing suppressions instead of
    /// replacing the file with only the current scan results.
    pub fn merge(&self, other: &VulnerabilityBaseline) -> Self {
        let mut entries = self.entries.clone();
        entries.extend(other.entries.iter().cloned());
        Self { entries }
    }

    /// Builds a baseline from a full (unfiltered) vulnerability report.
    ///
    /// Collects every `(package_name, current_version, vulnerability_id)` tuple
    /// present in the report. This is the data source for `--update-baseline`,
    /// which must save the **unfiltered** list.
    ///
    /// Malicious-package advisories (`MAL-`) are never recorded: malware must
    /// not be accepted in bulk by a baseline snapshot. Neither are unevaluated
    /// findings, whose severity nobody has seen yet.
    pub fn from_report(report: &[PackageVulnerabilities]) -> Self {
        let entries = report
            .iter()
            .flat_map(|pkg| {
                pkg.vulnerabilities()
                    .iter()
                    .filter(|vuln| !vuln.is_malicious() && !vuln.is_unevaluated())
                    .map(move |vuln| BaselineEntry {
                        package: pkg.package_name().to_string(),
                        version: pkg.current_version().to_string(),
                        id: normalize_vulnerability_id(vuln.id()),
                    })
            })
            .collect();
        Self { entries }
    }

    pub fn contains(&self, package: &str, version: &str, id: &str) -> bool {
        self.entries.contains(&BaselineEntry {
            package: package.to_string(),
            version: version.to_string(),
            id: normalize_vulnerability_id(id),
        })
    }

    /// Returns the entries in sorted, deterministic order so the adapter's
    /// saved file is stable across runs.
    pub fn entries(&self) -> Vec<&BaselineEntry> {
        let mut sorted: Vec<&BaselineEntry> = self.entries.iter().collect();
        sorted.sort_by(|a, b| {
            a.package
                .cmp(&b.package)
                .then(a.version.cmp(&b.version))
                .then(a.id.cmp(&b.id))
        });
        sorted
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

impl Default for VulnerabilityBaseline {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sbom_generation::domain::vulnerability::{
        PackageVulnerabilities, Severity, Vulnerability,
    };

    fn make_vuln(id: &str) -> Vulnerability {
        Vulnerability::new(id.to_string(), None, Severity::High, None, None, vec![]).unwrap()
    }

    fn make_pkg(name: &str, version: &str, vulns: Vec<Vulnerability>) -> PackageVulnerabilities {
        PackageVulnerabilities::new(name.to_string(), version.to_string(), vulns)
    }

    #[test]
    fn test_new_baseline_is_empty() {
        let baseline = VulnerabilityBaseline::new();
        assert!(baseline.is_empty());
        assert_eq!(baseline.len(), 0);
    }

    #[test]
    fn test_from_entries() {
        let entries = vec![
            BaselineEntry {
                package: "requests".into(),
                version: "2.31.0".into(),
                id: "CVE-2024-001".into(),
            },
            BaselineEntry {
                package: "flask".into(),
                version: "2.3.0".into(),
                id: "CVE-2024-002".into(),
            },
        ];
        let baseline = VulnerabilityBaseline::from_entries(entries);
        assert_eq!(baseline.len(), 2);
        assert!(!baseline.is_empty());
    }

    #[test]
    fn test_contains_exact_match() {
        let baseline = VulnerabilityBaseline::from_entries(vec![BaselineEntry {
            package: "requests".into(),
            version: "2.31.0".into(),
            id: "CVE-2024-001".into(),
        }]);

        assert!(baseline.contains("requests", "2.31.0", "CVE-2024-001"));
    }

    #[test]
    fn test_contains_is_case_insensitive() {
        let baseline = VulnerabilityBaseline::from_entries(vec![BaselineEntry {
            package: "requests".into(),
            version: "2.31.0".into(),
            id: "cve-2024-001".into(),
        }]);

        assert!(baseline.contains("requests", "2.31.0", "CVE-2024-001"));
        assert!(baseline.contains("requests", "2.31.0", "cve-2024-001"));
    }

    #[test]
    fn test_merge_preserves_existing_entries() {
        let existing = VulnerabilityBaseline::from_entries(vec![BaselineEntry {
            package: "requests".into(),
            version: "2.31.0".into(),
            id: "CVE-2024-001".into(),
        }]);
        let new_findings = VulnerabilityBaseline::from_entries(vec![BaselineEntry {
            package: "flask".into(),
            version: "2.3.0".into(),
            id: "CVE-2024-002".into(),
        }]);

        let merged = existing.merge(&new_findings);

        assert!(merged.contains("requests", "2.31.0", "CVE-2024-001"));
        assert!(merged.contains("flask", "2.3.0", "CVE-2024-002"));
        assert_eq!(merged.len(), 2);

        let merged_again = merged.merge(&new_findings);
        assert_eq!(
            merged_again.len(),
            2,
            "merging the same findings must not duplicate entries"
        );
    }

    #[test]
    fn test_contains_version_mismatch() {
        let baseline = VulnerabilityBaseline::from_entries(vec![BaselineEntry {
            package: "requests".into(),
            version: "2.31.0".into(),
            id: "CVE-2024-001".into(),
        }]);

        assert!(!baseline.contains("requests", "2.32.0", "CVE-2024-001"));
    }

    #[test]
    fn test_contains_id_mismatch() {
        let baseline = VulnerabilityBaseline::from_entries(vec![BaselineEntry {
            package: "requests".into(),
            version: "2.31.0".into(),
            id: "CVE-2024-001".into(),
        }]);

        assert!(!baseline.contains("requests", "2.31.0", "CVE-2024-999"));
    }

    #[test]
    fn test_contains_package_mismatch() {
        let baseline = VulnerabilityBaseline::from_entries(vec![BaselineEntry {
            package: "requests".into(),
            version: "2.31.0".into(),
            id: "CVE-2024-001".into(),
        }]);

        assert!(!baseline.contains("flask", "2.31.0", "CVE-2024-001"));
    }

    #[test]
    fn test_from_report() {
        let report = vec![
            make_pkg(
                "requests",
                "2.31.0",
                vec![make_vuln("CVE-2024-001"), make_vuln("CVE-2024-002")],
            ),
            make_pkg("flask", "2.3.0", vec![make_vuln("CVE-2024-003")]),
        ];

        let baseline = VulnerabilityBaseline::from_report(&report);
        assert_eq!(baseline.len(), 3);
        assert!(baseline.contains("requests", "2.31.0", "CVE-2024-001"));
        assert!(baseline.contains("requests", "2.31.0", "CVE-2024-002"));
        assert!(baseline.contains("flask", "2.3.0", "CVE-2024-003"));
    }

    #[test]
    fn test_from_report_round_trip() {
        let report = vec![make_pkg(
            "requests",
            "2.31.0",
            vec![make_vuln("CVE-2024-001")],
        )];

        let baseline = VulnerabilityBaseline::from_report(&report);
        assert!(baseline.contains("requests", "2.31.0", "CVE-2024-001"));
        assert!(!baseline.contains("requests", "2.32.0", "CVE-2024-001"));
    }

    #[test]
    fn test_entries_deterministic_order() {
        let entries = vec![
            BaselineEntry {
                package: "zlib".into(),
                version: "1.0.0".into(),
                id: "CVE-2024-002".into(),
            },
            BaselineEntry {
                package: "aiohttp".into(),
                version: "3.9.0".into(),
                id: "CVE-2024-001".into(),
            },
            BaselineEntry {
                package: "aiohttp".into(),
                version: "3.9.0".into(),
                id: "CVE-2024-003".into(),
            },
        ];
        let baseline = VulnerabilityBaseline::from_entries(entries);
        let sorted = baseline.entries();

        assert_eq!(sorted[0].package, "aiohttp");
        assert_eq!(sorted[0].id, "CVE-2024-001");
        assert_eq!(sorted[1].package, "aiohttp");
        assert_eq!(sorted[1].id, "CVE-2024-003");
        assert_eq!(sorted[2].package, "zlib");
    }

    #[test]
    fn test_default_is_empty() {
        let baseline = VulnerabilityBaseline::default();
        assert!(baseline.is_empty());
    }

    #[test]
    fn test_from_report_skips_malicious_advisories() {
        let report = vec![make_pkg(
            "evil-pkg",
            "1.0.0",
            vec![make_vuln("MAL-2024-0001"), make_vuln("CVE-2024-001")],
        )];

        let baseline = VulnerabilityBaseline::from_report(&report);
        assert_eq!(baseline.len(), 1);
        assert!(baseline.contains("evil-pkg", "1.0.0", "CVE-2024-001"));
        assert!(!baseline.contains("evil-pkg", "1.0.0", "MAL-2024-0001"));
    }

    #[test]
    fn test_from_report_skips_unevaluated_findings() {
        let unevaluated = Vulnerability::without_details("CVE-2024-002".to_string()).unwrap();
        let report = vec![make_pkg(
            "pkg",
            "1.0.0",
            vec![make_vuln("CVE-2024-001"), unevaluated],
        )];

        let baseline = VulnerabilityBaseline::from_report(&report);
        assert_eq!(baseline.len(), 1);
        assert!(!baseline.contains("pkg", "1.0.0", "CVE-2024-002"));
    }
}
