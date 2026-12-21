//! Maps license compliance findings to SARIF rules and results.
//!
//! Violations whose license is `"N/A"` are unknown-license denials; all others
//! are known-license denials.  Warnings are always unknown-license advisories.

use super::fingerprint::fingerprint;
use super::rules::RuleRegistry;
use super::schema::{
    Configuration, Level, Location, PartialFingerprints, ResultProperties, Rule, RuleProperties,
    SarifResult, Text,
};
use super::INFORMATION_URI;
use crate::application::read_models::license_compliance_view::{
    LicenseComplianceView, LicenseViolationView, LicenseWarningView,
};

const RULE_DENIED: &str = "uv-sbom/license-denied";
const RULE_UNKNOWN: &str = "uv-sbom/license-unknown";
const TAG: &str = "license";

pub(super) fn build_results(
    report: &LicenseComplianceView,
    lockfile_uri: &str,
    rules: &mut RuleRegistry,
) -> Vec<SarifResult> {
    let mut results: Vec<SarifResult> = report
        .violations
        .iter()
        .map(|v| {
            let (rule_id, rule) = if v.license == "N/A" {
                (RULE_UNKNOWN, unknown_rule(Level::Error))
            } else {
                (RULE_DENIED, denied_rule())
            };
            let rule_index = rules.register(rule);
            build_violation_result(v, rule_id, rule_index, lockfile_uri)
        })
        .collect();

    results.extend(report.warnings.iter().map(|w| {
        let rule_index = rules.register(unknown_rule(Level::Warning));
        build_warning_result(w, rule_index, lockfile_uri)
    }));

    results
}

fn build_violation_result(
    v: &LicenseViolationView,
    rule_id: &str,
    rule_index: usize,
    lockfile_uri: &str,
) -> SarifResult {
    let level = Level::Error;
    let msg = if v.license == "N/A" {
        format!(
            "{} {} has an unknown license and is denied by policy.",
            v.package_name, v.package_version
        )
    } else {
        format!(
            "{} {} uses license {} which is denied by policy.",
            v.package_name, v.package_version, v.license
        )
    };
    SarifResult {
        rule_id: rule_id.to_string(),
        rule_index,
        level,
        message: Text::new(msg),
        locations: vec![Location::lockfile(lockfile_uri)],
        partial_fingerprints: PartialFingerprints {
            primary_location_line_hash: fingerprint(rule_id, &v.package_name, &v.package_version),
        },
        properties: ResultProperties {
            tags: vec![TAG],
            security_severity: None,
            in_kev: None,
            epss_percentile: None,
        },
    }
}

fn build_warning_result(
    w: &LicenseWarningView,
    rule_index: usize,
    lockfile_uri: &str,
) -> SarifResult {
    SarifResult {
        rule_id: RULE_UNKNOWN.to_string(),
        rule_index,
        level: Level::Warning,
        message: Text::new(format!(
            "{} {} has an unknown license.",
            w.package_name, w.package_version
        )),
        locations: vec![Location::lockfile(lockfile_uri)],
        partial_fingerprints: PartialFingerprints {
            primary_location_line_hash: fingerprint(
                RULE_UNKNOWN,
                &w.package_name,
                &w.package_version,
            ),
        },
        properties: ResultProperties {
            tags: vec![TAG],
            security_severity: None,
            in_kev: None,
            epss_percentile: None,
        },
    }
}

fn denied_rule() -> Rule {
    Rule {
        id: RULE_DENIED.to_string(),
        short_description: Text::new("License denied by policy"),
        full_description: Text::new("uv-sbom/license-denied: License denied by policy"),
        help: Text::new("This package uses a license that your policy explicitly denies."),
        help_uri: INFORMATION_URI.to_string(),
        default_configuration: Configuration {
            level: Level::Error,
        },
        properties: RuleProperties {
            tags: vec![TAG],
            security_severity: None,
        },
    }
}

fn unknown_rule(level: Level) -> Rule {
    Rule {
        id: RULE_UNKNOWN.to_string(),
        short_description: Text::new("Unknown or unrecognized license"),
        full_description: Text::new("uv-sbom/license-unknown: Unknown or unrecognized license"),
        help: Text::new("This package has no recognized license. Review it manually before use."),
        help_uri: INFORMATION_URI.to_string(),
        default_configuration: Configuration { level },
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
    use crate::application::read_models::license_compliance_view::{
        LicenseComplianceSummary, LicenseComplianceView,
    };

    fn view_with(
        violations: Vec<LicenseViolationView>,
        warnings: Vec<LicenseWarningView>,
    ) -> LicenseComplianceView {
        let summary = LicenseComplianceSummary {
            violation_count: violations.len(),
            warning_count: warnings.len(),
        };
        LicenseComplianceView {
            has_violations: !violations.is_empty(),
            violations,
            warnings,
            summary,
        }
    }

    fn denied_violation(name: &str, license: &str) -> LicenseViolationView {
        LicenseViolationView {
            package_name: name.to_string(),
            package_version: "1.0.0".to_string(),
            license: license.to_string(),
            reason: "Denied by policy".to_string(),
            matched_pattern: Some(license.to_string()),
        }
    }

    fn unknown_violation(name: &str) -> LicenseViolationView {
        LicenseViolationView {
            package_name: name.to_string(),
            package_version: "1.0.0".to_string(),
            license: "N/A".to_string(),
            reason: "Unknown license denied".to_string(),
            matched_pattern: None,
        }
    }

    fn warning(name: &str) -> LicenseWarningView {
        LicenseWarningView {
            package_name: name.to_string(),
            package_version: "1.0.0".to_string(),
        }
    }

    #[test]
    fn test_denied_violation_uses_denied_rule() {
        let report = view_with(vec![denied_violation("requests", "GPL-3.0")], vec![]);
        let mut rules = RuleRegistry::default();
        let results = build_results(&report, DEFAULT_LOCKFILE_URI, &mut rules);

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].rule_id, RULE_DENIED);
        assert_eq!(results[0].level, Level::Error);
        assert!(results[0].message.text.contains("GPL-3.0"));
    }

    #[test]
    fn test_unknown_violation_uses_unknown_rule_at_error() {
        let report = view_with(vec![unknown_violation("mystery-pkg")], vec![]);
        let mut rules = RuleRegistry::default();
        let results = build_results(&report, DEFAULT_LOCKFILE_URI, &mut rules);

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].rule_id, RULE_UNKNOWN);
        assert_eq!(results[0].level, Level::Error);
        assert!(results[0].message.text.contains("unknown license"));
    }

    #[test]
    fn test_warning_uses_unknown_rule_at_warning() {
        let report = view_with(vec![], vec![warning("some-lib")]);
        let mut rules = RuleRegistry::default();
        let results = build_results(&report, DEFAULT_LOCKFILE_URI, &mut rules);

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].rule_id, RULE_UNKNOWN);
        assert_eq!(results[0].level, Level::Warning);
    }

    #[test]
    fn test_mixed_findings_share_unknown_rule() {
        let report = view_with(vec![unknown_violation("a")], vec![warning("b")]);
        let mut rules = RuleRegistry::default();
        let results = build_results(&report, DEFAULT_LOCKFILE_URI, &mut rules);

        assert_eq!(results.len(), 2);
        assert_eq!(results[0].rule_index, results[1].rule_index);
        let rule_defs = rules.into_rules();
        assert_eq!(rule_defs.len(), 1);
        assert_eq!(rule_defs[0].default_configuration.level, Level::Error);
    }

    #[test]
    fn test_denied_and_unknown_produce_separate_rules() {
        let report = view_with(
            vec![denied_violation("a", "MIT"), unknown_violation("b")],
            vec![],
        );
        let mut rules = RuleRegistry::default();
        let results = build_results(&report, DEFAULT_LOCKFILE_URI, &mut rules);

        assert_eq!(results.len(), 2);
        assert_ne!(results[0].rule_index, results[1].rule_index);
        assert_eq!(rules.into_rules().len(), 2);
    }

    #[test]
    fn test_empty_report_produces_no_results() {
        let report = view_with(vec![], vec![]);
        let mut rules = RuleRegistry::default();
        let results = build_results(&report, DEFAULT_LOCKFILE_URI, &mut rules);
        assert!(results.is_empty());
        assert!(rules.into_rules().is_empty());
    }

    #[test]
    fn test_fingerprints_differ_between_denied_and_unknown_for_same_package() {
        let report = view_with(
            vec![denied_violation("pkg", "GPL-3.0"), unknown_violation("pkg")],
            vec![],
        );
        let mut rules = RuleRegistry::default();
        let results = build_results(&report, DEFAULT_LOCKFILE_URI, &mut rules);
        assert_ne!(
            results[0].partial_fingerprints.primary_location_line_hash,
            results[1].partial_fingerprints.primary_location_line_hash,
        );
    }
}
