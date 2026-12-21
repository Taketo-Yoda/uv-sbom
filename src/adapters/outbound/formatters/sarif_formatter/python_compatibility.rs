//! Maps Python-incompatibility findings to SARIF rules and results.

use super::fingerprint::fingerprint;
use super::rules::RuleRegistry;
use super::schema::{
    Configuration, Level, Location, PartialFingerprints, ResultProperties, Rule, RuleProperties,
    SarifResult, Text,
};
use super::INFORMATION_URI;
use crate::application::read_models::python_compatibility::PythonCompatibilityReport;

const RULE_ID: &str = "uv-sbom/python-incompatible";
const TAG: &str = "compatibility";

pub(super) fn build_results(
    report: &PythonCompatibilityReport,
    lockfile_uri: &str,
    rules: &mut RuleRegistry,
) -> Vec<SarifResult> {
    report
        .incompatible
        .iter()
        .map(|pkg| {
            let rule_index = rules.register(rule());
            let constraint = pkg
                .requires_python
                .as_deref()
                .unwrap_or("(unknown constraint)");
            SarifResult {
                rule_id: RULE_ID.to_string(),
                rule_index,
                level: Level::Warning,
                message: Text::new(format!(
                    "{} {} requires Python {constraint} which is incompatible with target Python {}.",
                    pkg.name, pkg.version, report.target_python
                )),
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
        short_description: Text::new("Python version incompatibility"),
        full_description: Text::new(
            "uv-sbom/python-incompatible: Python version incompatibility",
        ),
        help: Text::new(
            "This package declares a requires-python constraint that excludes the target Python version.",
        ),
        help_uri: INFORMATION_URI.to_string(),
        default_configuration: Configuration {
            level: Level::Warning,
        },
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
    use crate::application::read_models::python_compatibility::PythonIncompatibilityView;

    fn pkg(name: &str, requires: Option<&str>) -> PythonIncompatibilityView {
        PythonIncompatibilityView {
            name: name.to_string(),
            version: "1.0.0".to_string(),
            requires_python: requires.map(|s| s.to_string()),
            is_direct: true,
        }
    }

    #[test]
    fn test_single_incompatible_package() {
        let report = PythonCompatibilityReport {
            target_python: "3.13".to_string(),
            incompatible: vec![pkg("old-lib", Some(">=3.7,<3.12"))],
        };
        let mut rules = RuleRegistry::default();
        let results = build_results(&report, DEFAULT_LOCKFILE_URI, &mut rules);

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].rule_id, RULE_ID);
        assert_eq!(results[0].level, Level::Warning);
        assert!(results[0].message.text.contains(">=3.7,<3.12"));
        assert!(results[0].message.text.contains("target Python 3.13"));
    }

    #[test]
    fn test_missing_requires_python_shows_fallback() {
        let report = PythonCompatibilityReport {
            target_python: "3.13".to_string(),
            incompatible: vec![pkg("mystery", None)],
        };
        let mut rules = RuleRegistry::default();
        let results = build_results(&report, DEFAULT_LOCKFILE_URI, &mut rules);

        assert!(results[0].message.text.contains("(unknown constraint)"));
    }

    #[test]
    fn test_multiple_packages_share_rule() {
        let report = PythonCompatibilityReport {
            target_python: "3.13".to_string(),
            incompatible: vec![pkg("a", Some(">=3.7,<3.12")), pkg("b", Some(">=3.8,<3.11"))],
        };
        let mut rules = RuleRegistry::default();
        let results = build_results(&report, DEFAULT_LOCKFILE_URI, &mut rules);

        assert_eq!(results.len(), 2);
        assert_eq!(results[0].rule_index, results[1].rule_index);
        assert_eq!(rules.into_rules().len(), 1);
    }

    #[test]
    fn test_empty_report() {
        let report = PythonCompatibilityReport {
            target_python: "3.13".to_string(),
            incompatible: vec![],
        };
        let mut rules = RuleRegistry::default();
        let results = build_results(&report, DEFAULT_LOCKFILE_URI, &mut rules);
        assert!(results.is_empty());
        assert!(rules.into_rules().is_empty());
    }
}
