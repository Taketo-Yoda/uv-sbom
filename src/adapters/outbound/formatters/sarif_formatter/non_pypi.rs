//! Maps non-PyPI source findings to SARIF rules and results.

use super::fingerprint::fingerprint;
use super::rules::RuleRegistry;
use super::schema::{
    Configuration, Level, Location, PartialFingerprints, ResultProperties, Rule, RuleProperties,
    SarifResult, Text,
};
use super::INFORMATION_URI;
use crate::application::read_models::non_pypi_package::NonPyPiPackagesReport;

const RULE_ID: &str = "uv-sbom/non-pypi-source";
const TAG: &str = "supply-chain";

pub(super) fn build_results(
    report: &NonPyPiPackagesReport,
    lockfile_uri: &str,
    rules: &mut RuleRegistry,
) -> Vec<SarifResult> {
    report
        .packages
        .iter()
        .map(|pkg| {
            let rule_index = rules.register(rule());
            let msg = if pkg.source_location.is_empty() {
                format!(
                    "{} {} is sourced from {}.",
                    pkg.name, pkg.version, pkg.source_label
                )
            } else {
                format!(
                    "{} {} is sourced from {} ({}).",
                    pkg.name, pkg.version, pkg.source_label, pkg.source_location
                )
            };
            SarifResult {
                rule_id: RULE_ID.to_string(),
                rule_index,
                level: Level::Note,
                message: Text::new(msg),
                locations: vec![Location::lockfile(lockfile_uri)],
                partial_fingerprints: PartialFingerprints {
                    primary_location_line_hash: fingerprint(RULE_ID, &pkg.name, &pkg.version),
                },
                properties: ResultProperties {
                    tags: vec![TAG],
                    security_severity: None,
                    in_kev: None,
                    epss_percentile: None,
                },
            }
        })
        .collect()
}

fn rule() -> Rule {
    Rule {
        id: RULE_ID.to_string(),
        short_description: Text::new("Non-PyPI package source"),
        full_description: Text::new("uv-sbom/non-pypi-source: Non-PyPI package source"),
        help: Text::new("This package is not sourced from the canonical PyPI registry."),
        help_uri: INFORMATION_URI.to_string(),
        default_configuration: Configuration { level: Level::Note },
        properties: RuleProperties {
            tags: vec![TAG],
            security_severity: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::super::DEFAULT_LOCKFILE_URI;
    use super::*;
    use crate::application::read_models::non_pypi_package::NonPyPiPackageView;

    fn pkg(name: &str, label: &str, location: &str) -> NonPyPiPackageView {
        NonPyPiPackageView {
            name: name.to_string(),
            version: "1.0.0".to_string(),
            source_label: label.to_string(),
            source_location: location.to_string(),
            is_direct: true,
        }
    }

    #[test]
    fn test_package_with_location() {
        let report = NonPyPiPackagesReport {
            packages: vec![pkg("my-lib", "Git", "https://github.com/example/repo")],
        };
        let mut rules = RuleRegistry::default();
        let results = build_results(&report, DEFAULT_LOCKFILE_URI, &mut rules);

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].rule_id, RULE_ID);
        assert_eq!(results[0].level, Level::Note);
        assert!(results[0]
            .message
            .text
            .contains("Git (https://github.com/example/repo)"));
    }

    #[test]
    fn test_package_without_location() {
        let report = NonPyPiPackagesReport {
            packages: vec![pkg("my-lib", "Direct URL", "")],
        };
        let mut rules = RuleRegistry::default();
        let results = build_results(&report, DEFAULT_LOCKFILE_URI, &mut rules);

        assert_eq!(results.len(), 1);
        assert!(results[0].message.text.ends_with("Direct URL."));
        assert!(!results[0].message.text.contains("()"));
    }

    #[test]
    fn test_multiple_packages_share_rule() {
        let report = NonPyPiPackagesReport {
            packages: vec![
                pkg("a", "Git", "https://example.com/a"),
                pkg("b", "Private Registry", "https://private.example.com"),
            ],
        };
        let mut rules = RuleRegistry::default();
        let results = build_results(&report, DEFAULT_LOCKFILE_URI, &mut rules);

        assert_eq!(results.len(), 2);
        assert_eq!(results[0].rule_index, results[1].rule_index);
        assert_eq!(rules.into_rules().len(), 1);
    }

    #[test]
    fn test_empty_report() {
        let report = NonPyPiPackagesReport::default();
        let mut rules = RuleRegistry::default();
        let results = build_results(&report, DEFAULT_LOCKFILE_URI, &mut rules);
        assert!(results.is_empty());
        assert!(rules.into_rules().is_empty());
    }
}
