//! Maps abandoned-package findings to SARIF rules and results.

use super::fingerprint::fingerprint;
use super::rules::RuleRegistry;
use super::schema::{
    Configuration, Level, Location, PartialFingerprints, ResultProperties, Rule, RuleProperties,
    SarifResult, Text,
};
use super::INFORMATION_URI;
use crate::application::read_models::abandoned_package::AbandonedPackagesReport;

const RULE_ID: &str = "uv-sbom/abandoned-package";
const TAG: &str = "maintenance";

pub(super) fn build_results(
    report: &AbandonedPackagesReport,
    lockfile_uri: &str,
    rules: &mut RuleRegistry,
) -> Vec<SarifResult> {
    report
        .packages
        .iter()
        .map(|pkg| {
            let rule_index = rules.register(rule());
            SarifResult {
                rule_id: RULE_ID.to_string(),
                rule_index,
                level: Level::Note,
                message: Text::new(format!(
                    "{} {} has had no releases for {} days (threshold: {} days).",
                    pkg.name, pkg.version, pkg.days_inactive, report.threshold_days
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
        short_description: Text::new("Abandoned package"),
        full_description: Text::new("uv-sbom/abandoned-package: Abandoned package"),
        help: Text::new(
            "This package has had no releases for an extended period and may be unmaintained.",
        ),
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
    use crate::application::read_models::abandoned_package::AbandonedPackageView;
    use chrono::NaiveDate;

    fn pkg(name: &str, days: i64) -> AbandonedPackageView {
        AbandonedPackageView {
            name: name.to_string(),
            version: "1.0.0".to_string(),
            last_release_date: NaiveDate::from_ymd_opt(2020, 1, 1).unwrap(),
            days_inactive: days,
            is_direct: true,
        }
    }

    #[test]
    fn test_single_abandoned_package() {
        let report = AbandonedPackagesReport {
            packages: vec![pkg("old-lib", 800)],
            threshold_days: 730,
        };
        let mut rules = RuleRegistry::default();
        let results = build_results(&report, DEFAULT_LOCKFILE_URI, &mut rules);

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].rule_id, RULE_ID);
        assert_eq!(results[0].level, Level::Note);
        assert!(results[0].message.text.contains("800 days"));
        assert!(results[0].message.text.contains("threshold: 730 days"));
    }

    #[test]
    fn test_multiple_packages_share_rule() {
        let report = AbandonedPackagesReport {
            packages: vec![pkg("a", 800), pkg("b", 900)],
            threshold_days: 730,
        };
        let mut rules = RuleRegistry::default();
        let results = build_results(&report, DEFAULT_LOCKFILE_URI, &mut rules);

        assert_eq!(results.len(), 2);
        assert_eq!(results[0].rule_index, results[1].rule_index);
        assert_eq!(rules.into_rules().len(), 1);
    }

    #[test]
    fn test_empty_report() {
        let report = AbandonedPackagesReport::default();
        let mut rules = RuleRegistry::default();
        let results = build_results(&report, DEFAULT_LOCKFILE_URI, &mut rules);
        assert!(results.is_empty());
        assert!(rules.into_rules().is_empty());
    }
}
