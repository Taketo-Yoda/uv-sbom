//! Maps fresh-release findings to SARIF rules and results.

use super::fingerprint::fingerprint;
use super::rules::RuleRegistry;
use super::schema::{
    Configuration, Level, Location, PartialFingerprints, ResultProperties, Rule, RuleProperties,
    SarifResult, Text,
};
use super::INFORMATION_URI;
use crate::application::read_models::fresh_release::FreshReleaseReport;

const RULE_ID: &str = "uv-sbom/fresh-release";
const TAG: &str = "supply-chain";

pub(super) fn build_results(
    report: &FreshReleaseReport,
    lockfile_uri: &str,
    rules: &mut RuleRegistry,
) -> Vec<SarifResult> {
    report
        .findings
        .iter()
        .map(|finding| {
            let rule_index = rules.register(rule());
            let upload_date = finding.upload_time.format("%Y-%m-%d");
            SarifResult {
                rule_id: RULE_ID.to_string(),
                rule_index,
                level: Level::Warning,
                message: Text::new(format!(
                    "{} {} was published to PyPI on {} ({} days ago, threshold: {} days).",
                    finding.name,
                    finding.version,
                    upload_date,
                    finding.days_since_release,
                    report.threshold_days
                )),
                locations: vec![Location::lockfile(lockfile_uri)],
                partial_fingerprints: PartialFingerprints {
                    primary_location_line_hash: fingerprint(
                        RULE_ID,
                        &finding.name,
                        &finding.version,
                    ),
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
        short_description: Text::new("Fresh release"),
        full_description: Text::new("uv-sbom/fresh-release: Fresh release"),
        help: Text::new(
            "This package version was published to PyPI very recently and may not have been fully vetted.",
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
    use crate::application::read_models::fresh_release::{FreshReleaseReport, FreshReleaseView};
    use chrono::{TimeZone, Utc};

    fn finding(name: &str, days: u64) -> FreshReleaseView {
        FreshReleaseView {
            name: name.to_string(),
            version: "1.0.0".to_string(),
            is_direct: false,
            upload_time: Utc.with_ymd_and_hms(2026, 12, 18, 0, 0, 0).unwrap(),
            days_since_release: days,
        }
    }

    #[test]
    fn test_single_fresh_release() {
        let report = FreshReleaseReport {
            findings: vec![finding("new-pkg", 2)],
            threshold_days: 7,
        };
        let mut rules = RuleRegistry::default();
        let results = build_results(&report, DEFAULT_LOCKFILE_URI, &mut rules);

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].rule_id, RULE_ID);
        assert_eq!(results[0].level, Level::Warning);
        let msg = &results[0].message.text;
        assert!(msg.contains("new-pkg 1.0.0"));
        assert!(msg.contains("2026-12-18"));
        assert!(msg.contains("2 days ago"));
        assert!(msg.contains("threshold: 7 days"));
    }

    #[test]
    fn test_multiple_findings_share_rule() {
        let report = FreshReleaseReport {
            findings: vec![finding("a", 1), finding("b", 3)],
            threshold_days: 7,
        };
        let mut rules = RuleRegistry::default();
        let results = build_results(&report, DEFAULT_LOCKFILE_URI, &mut rules);

        assert_eq!(results.len(), 2);
        assert_eq!(results[0].rule_index, results[1].rule_index);
        assert_eq!(rules.into_rules().len(), 1);
    }

    #[test]
    fn test_empty_report() {
        let report = FreshReleaseReport::default();
        let mut rules = RuleRegistry::default();
        let results = build_results(&report, DEFAULT_LOCKFILE_URI, &mut rules);
        assert!(results.is_empty());
        assert!(rules.into_rules().is_empty());
    }

    #[test]
    fn test_fingerprints_differ_between_findings() {
        let report = FreshReleaseReport {
            findings: vec![finding("a", 1), finding("b", 3)],
            threshold_days: 7,
        };
        let mut rules = RuleRegistry::default();
        let results = build_results(&report, DEFAULT_LOCKFILE_URI, &mut rules);
        assert_ne!(
            results[0].partial_fingerprints.primary_location_line_hash,
            results[1].partial_fingerprints.primary_location_line_hash,
        );
    }
}
