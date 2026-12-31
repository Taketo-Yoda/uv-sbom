mod abandoned;
mod fingerprint;
mod fresh_release;
mod license;
mod non_pypi;
mod python_compatibility;
mod rules;
mod schema;
mod vulnerability;
mod yanked;

use crate::application::ports::SbomFormatter;
use crate::application::read_models::SbomReadModel;
use crate::shared::Result;
use rules::RuleRegistry;
use schema::{Artifact, Driver, Run, SarifLog, Tool};

const SARIF_VERSION: &str = "2.1.0";
const SARIF_SCHEMA_URI: &str =
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json";
pub(super) const INFORMATION_URI: &str = "https://github.com/Taketo-Yoda/uv-sbom";

#[cfg(test)]
pub(crate) const DEFAULT_LOCKFILE_URI: &str = "uv.lock";

/// Formats findings as SARIF 2.1.0 JSON for code scanning platforms.
///
/// Unlike the other `SbomFormatter` implementations, the output lists findings
/// rather than components: each finding becomes a result located in the
/// scanned lockfile, referring to a rule definition.
pub struct SarifFormatter {
    lockfile_uri: String,
}

impl SarifFormatter {
    /// Creates a `SarifFormatter` whose artifact and result locations point at
    /// `lockfile_uri`, the scanned lockfile's path relative to the repository root.
    pub fn new(lockfile_uri: impl Into<String>) -> Self {
        Self {
            lockfile_uri: lockfile_uri.into(),
        }
    }
}

impl SbomFormatter for SarifFormatter {
    fn format(&self, model: &SbomReadModel) -> Result<String> {
        let uri = self.lockfile_uri.as_str();
        let mut rules = RuleRegistry::default();

        let mut results = model
            .vulnerabilities
            .as_ref()
            .map(|report| vulnerability::build_results(report, uri, &mut rules))
            .unwrap_or_default();

        if let Some(ref report) = model.license_compliance {
            results.extend(license::build_results(report, uri, &mut rules));
        }
        if let Some(ref report) = model.yanked_packages {
            results.extend(yanked::build_results(report, uri, &mut rules));
        }
        if let Some(ref report) = model.abandoned_packages {
            results.extend(abandoned::build_results(report, uri, &mut rules));
        }
        if let Some(ref report) = model.python_compatibility {
            results.extend(python_compatibility::build_results(report, uri, &mut rules));
        }
        if let Some(ref report) = model.non_pypi_packages {
            results.extend(non_pypi::build_results(report, uri, &mut rules));
        }
        if let Some(ref report) = model.fresh_releases {
            results.extend(fresh_release::build_results(report, uri, &mut rules));
        }

        let log = SarifLog {
            schema: SARIF_SCHEMA_URI,
            version: SARIF_VERSION,
            runs: vec![Run {
                tool: Tool {
                    driver: Driver {
                        name: model.metadata.tool_name.clone(),
                        version: model.metadata.tool_version.clone(),
                        information_uri: INFORMATION_URI,
                        rules: rules.into_rules(),
                    },
                },
                artifacts: vec![Artifact::lockfile(uri)],
                results,
            }],
        };

        serde_json::to_string_pretty(&log).map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::read_models::{
        GenerationContext, SbomMetadataView, SeverityView, VulnerabilityReportView,
        VulnerabilityView,
    };
    use serde_json::{json, Value};

    fn model(vulnerabilities: Option<VulnerabilityReportView>) -> SbomReadModel {
        SbomReadModel {
            metadata: SbomMetadataView {
                timestamp: "2024-01-01T00:00:00Z".to_string(),
                tool_name: "uv-sbom".to_string(),
                tool_version: "1.0.0".to_string(),
                serial_number: "urn:uuid:test-123".to_string(),
                component: None,
                generation_context: GenerationContext::default(),
            },
            components: vec![],
            dependencies: None,
            vulnerabilities,
            license_compliance: None,
            resolution_guide: None,
            upgrade_recommendations: None,
            abandoned_packages: None,
            non_pypi_packages: None,
            python_compatibility: None,
            yanked_packages: None,
            fresh_releases: None,
            explain_view: None,
            dependency_tree: None,
            baseline_suppressed_count: 0,
            applied_group_filter: vec![],
            minimum_elements: None,
        }
    }

    fn vuln(id: &str, package: &str) -> VulnerabilityView {
        VulnerabilityView {
            bom_ref: format!("{id}-{package}"),
            id: id.to_string(),
            affected_component: format!("pkg:pypi/{package}@1.0.0"),
            affected_component_name: package.to_string(),
            affected_version: "1.0.0".to_string(),
            cvss_score: Some(9.8),
            cvss_vector: None,
            severity: SeverityView::Critical,
            fixed_version: Some("1.0.1".to_string()),
            description: Some("Request smuggling".to_string()),
            source_url: None,
            epss_percentile: None,
            in_kev: None,
            is_malicious: false,
        }
    }

    fn format(actionable: Vec<VulnerabilityView>) -> Value {
        let report = VulnerabilityReportView {
            actionable,
            ..Default::default()
        };
        let json = SarifFormatter::new(DEFAULT_LOCKFILE_URI)
            .format(&model(Some(report)))
            .unwrap();
        serde_json::from_str(&json).unwrap()
    }

    /// Returns the fingerprint of the finding about `package`.
    fn fingerprint_of(log: &Value, package: &str) -> Value {
        let results = log["runs"][0]["results"].as_array().unwrap();
        let result = results
            .iter()
            .find(|r| {
                let text = r["message"]["text"].as_str().unwrap();
                text.starts_with(package)
            })
            .unwrap();
        result["partialFingerprints"]["primaryLocationLineHash"].clone()
    }

    #[test]
    fn test_format_single_finding_produces_complete_document() {
        let log = format(vec![vuln("CVE-2024-1234", "requests")]);
        let url = "https://nvd.nist.gov/vuln/detail/CVE-2024-1234";
        assert_eq!(
            log,
            json!({
                "$schema": SARIF_SCHEMA_URI,
                "version": "2.1.0",
                "runs": [{
                    "tool": { "driver": {
                        "name": "uv-sbom",
                        "version": "1.0.0",
                        "informationUri": "https://github.com/Taketo-Yoda/uv-sbom",
                        "rules": [{
                            "id": "CVE-2024-1234",
                            "shortDescription": { "text": "Request smuggling" },
                            "fullDescription": { "text": "CVE-2024-1234: Request smuggling" },
                            "help": { "text": format!("See {url} for details about this advisory.") },
                            "helpUri": url,
                            "defaultConfiguration": { "level": "error" },
                            "properties": { "tags": ["security"], "security-severity": "9.8" }
                        }]
                    }},
                    "artifacts": [{ "location": { "uri": "uv.lock" } }],
                    "results": [{
                        "ruleId": "CVE-2024-1234",
                        "ruleIndex": 0,
                        "level": "error",
                        "message": {
                            "text": "requests 1.0.0 is affected by CVE-2024-1234. Fixed in 1.0.1."
                        },
                        "locations": [{
                            "physicalLocation": { "artifactLocation": { "uri": "uv.lock" } }
                        }],
                        "partialFingerprints": {
                            "primaryLocationLineHash":
                                fingerprint::fingerprint("CVE-2024-1234", "requests", "1.0.0")
                        },
                        "properties": { "tags": ["security"], "security-severity": "9.8" }
                    }]
                }]
            })
        );
    }

    #[test]
    fn test_format_without_findings_writes_empty_results() {
        let unchecked = SarifFormatter::new(DEFAULT_LOCKFILE_URI)
            .format(&model(None))
            .unwrap();
        for log in [serde_json::from_str(&unchecked).unwrap(), format(vec![])] {
            let run: &Value = &log["runs"][0];
            assert_eq!(run["results"], json!([]));
            assert_eq!(run["tool"]["driver"]["rules"], json!([]));
        }
    }

    #[test]
    fn test_format_unrelated_finding_added_keeps_fingerprint() {
        let before = format(vec![vuln("CVE-2024-1234", "requests")]);
        let after = format(vec![
            vuln("CVE-2024-9999", "aiohttp"),
            vuln("CVE-2024-1234", "requests"),
        ]);
        assert_eq!(
            fingerprint_of(&before, "requests"),
            fingerprint_of(&after, "requests")
        );
    }

    #[test]
    fn test_format_same_finding_listed_twice_keeps_both_results() {
        let log = format(vec![
            vuln("CVE-2024-1234", "requests"),
            vuln("CVE-2024-1234", "requests"),
        ]);
        let results = &log["runs"][0]["results"];
        assert_eq!(results.as_array().unwrap().len(), 2);
        assert_eq!(
            results[0]["partialFingerprints"],
            results[1]["partialFingerprints"]
        );
    }

    #[test]
    fn test_format_license_findings() {
        use crate::application::read_models::license_compliance_view::*;
        let mut m = model(None);
        m.license_compliance = Some(LicenseComplianceView {
            violations: vec![LicenseViolationView {
                package_name: "bad-lib".to_string(),
                package_version: "2.0.0".to_string(),
                license: "GPL-3.0".to_string(),
                reason: "Denied".to_string(),
                matched_pattern: Some("GPL-*".to_string()),
            }],
            warnings: vec![LicenseWarningView {
                package_name: "mystery".to_string(),
                package_version: "0.1.0".to_string(),
            }],
            has_violations: true,
            summary: LicenseComplianceSummary {
                violation_count: 1,
                warning_count: 1,
            },
        });
        let json = format_model(&m);
        let results = json["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0]["ruleId"], "uv-sbom/license-denied");
        assert_eq!(results[0]["level"], "error");
        assert_eq!(results[1]["ruleId"], "uv-sbom/license-unknown");
        assert_eq!(results[1]["level"], "warning");
    }

    #[test]
    fn test_format_yanked_findings() {
        use crate::application::read_models::yanked_package::*;
        let mut m = model(None);
        m.yanked_packages = Some(YankedPackagesReport {
            packages: vec![YankedPackageView {
                name: "old-pkg".to_string(),
                version: "1.0.0".to_string(),
                reason: Some("security".to_string()),
                is_direct: true,
            }],
        });
        let json = format_model(&m);
        let results = json["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0]["ruleId"], "uv-sbom/yanked-version");
        assert_eq!(results[0]["level"], "error");
    }

    #[test]
    fn test_format_abandoned_findings() {
        use crate::application::read_models::abandoned_package::*;
        use chrono::NaiveDate;
        let mut m = model(None);
        m.abandoned_packages = Some(AbandonedPackagesReport {
            packages: vec![AbandonedPackageView {
                name: "stale".to_string(),
                version: "0.5.0".to_string(),
                last_release_date: NaiveDate::from_ymd_opt(2020, 1, 1).unwrap(),
                days_inactive: 800,
                is_direct: false,
            }],
            threshold_days: 730,
        });
        let json = format_model(&m);
        let results = json["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0]["ruleId"], "uv-sbom/abandoned-package");
        assert_eq!(results[0]["level"], "note");
        assert!(results[0]["message"]["text"]
            .as_str()
            .unwrap()
            .contains("800 days"));
    }

    #[test]
    fn test_format_python_compatibility_findings() {
        use crate::application::read_models::python_compatibility::*;
        let mut m = model(None);
        m.python_compatibility = Some(PythonCompatibilityReport {
            target_python: "3.13".to_string(),
            incompatible: vec![PythonIncompatibilityView {
                name: "legacy".to_string(),
                version: "1.0.0".to_string(),
                requires_python: Some(">=3.7,<3.12".to_string()),
                is_direct: true,
            }],
        });
        let json = format_model(&m);
        let results = json["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0]["ruleId"], "uv-sbom/python-incompatible");
        assert_eq!(results[0]["level"], "warning");
    }

    #[test]
    fn test_format_non_pypi_findings() {
        use crate::application::read_models::non_pypi_package::*;
        let mut m = model(None);
        m.non_pypi_packages = Some(NonPyPiPackagesReport {
            packages: vec![NonPyPiPackageView {
                name: "internal".to_string(),
                version: "0.1.0".to_string(),
                source_label: "Git".to_string(),
                source_location: "https://github.com/example/repo".to_string(),
                is_direct: true,
            }],
        });
        let json = format_model(&m);
        let results = json["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0]["ruleId"], "uv-sbom/non-pypi-source");
        assert_eq!(results[0]["level"], "note");
    }

    #[test]
    fn test_format_fresh_release_findings() {
        use crate::application::read_models::fresh_release::*;
        use chrono::{TimeZone, Utc};
        let mut m = model(None);
        m.fresh_releases = Some(FreshReleaseReport {
            findings: vec![FreshReleaseView {
                name: "new-pkg".to_string(),
                version: "1.0.0".to_string(),
                is_direct: false,
                upload_time: Utc.with_ymd_and_hms(2026, 12, 18, 0, 0, 0).unwrap(),
                days_since_release: 2,
            }],
            threshold_days: 7,
        });
        let json = format_model(&m);
        let results = json["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0]["ruleId"], "uv-sbom/fresh-release");
        assert_eq!(results[0]["level"], "warning");
        let msg = results[0]["message"]["text"].as_str().unwrap();
        assert!(msg.contains("2026-12-18"));
        assert!(msg.contains("2 days ago"));
    }

    #[test]
    fn test_cross_type_fingerprint_stability() {
        use crate::application::read_models::yanked_package::*;

        let vuln_only = format(vec![vuln("CVE-2024-1234", "requests")]);
        let vuln_fp = fingerprint_of(&vuln_only, "requests");

        let mut m = model(Some(VulnerabilityReportView {
            actionable: vec![vuln("CVE-2024-1234", "requests")],
            ..Default::default()
        }));
        m.yanked_packages = Some(YankedPackagesReport {
            packages: vec![YankedPackageView {
                name: "other-pkg".to_string(),
                version: "1.0.0".to_string(),
                reason: None,
                is_direct: true,
            }],
        });
        let combined = format_model(&m);
        let combined_fp = fingerprint_of(&combined, "requests");

        assert_eq!(vuln_fp, combined_fp);
    }

    /// Builds a model with one finding of every result type.
    fn all_findings_model() -> SbomReadModel {
        use crate::application::read_models::{
            abandoned_package::*, fresh_release::*, license_compliance_view::*,
            non_pypi_package::*, python_compatibility::*, yanked_package::*,
        };
        use chrono::{NaiveDate, TimeZone, Utc};

        let mut m = model(Some(VulnerabilityReportView {
            actionable: vec![vuln("CVE-2024-1234", "requests")],
            ..Default::default()
        }));
        m.license_compliance = Some(LicenseComplianceView {
            violations: vec![LicenseViolationView {
                package_name: "gpl-lib".to_string(),
                package_version: "1.0.0".to_string(),
                license: "GPL-3.0".to_string(),
                reason: "Denied".to_string(),
                matched_pattern: None,
            }],
            warnings: vec![],
            has_violations: true,
            summary: LicenseComplianceSummary {
                violation_count: 1,
                warning_count: 0,
            },
        });
        m.yanked_packages = Some(YankedPackagesReport {
            packages: vec![YankedPackageView {
                name: "yanked-pkg".to_string(),
                version: "1.0.0".to_string(),
                reason: None,
                is_direct: true,
            }],
        });
        m.abandoned_packages = Some(AbandonedPackagesReport {
            packages: vec![AbandonedPackageView {
                name: "old-pkg".to_string(),
                version: "1.0.0".to_string(),
                last_release_date: NaiveDate::from_ymd_opt(2020, 1, 1).unwrap(),
                days_inactive: 800,
                is_direct: true,
            }],
            threshold_days: 730,
        });
        m.python_compatibility = Some(PythonCompatibilityReport {
            target_python: "3.13".to_string(),
            incompatible: vec![PythonIncompatibilityView {
                name: "legacy".to_string(),
                version: "1.0.0".to_string(),
                requires_python: Some(">=3.7,<3.12".to_string()),
                is_direct: true,
            }],
        });
        m.non_pypi_packages = Some(NonPyPiPackagesReport {
            packages: vec![NonPyPiPackageView {
                name: "internal".to_string(),
                version: "1.0.0".to_string(),
                source_label: "Git".to_string(),
                source_location: "https://example.com".to_string(),
                is_direct: true,
            }],
        });
        m.fresh_releases = Some(FreshReleaseReport {
            findings: vec![FreshReleaseView {
                name: "new-pkg".to_string(),
                version: "1.0.0".to_string(),
                is_direct: false,
                upload_time: Utc.with_ymd_and_hms(2026, 12, 18, 0, 0, 0).unwrap(),
                days_since_release: 2,
            }],
            threshold_days: 7,
        });
        m
    }

    #[test]
    fn test_all_finding_types_together_produce_distinct_rules() {
        let m = all_findings_model();
        let json = format_model(&m);
        let results = json["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 7);

        let rule_ids: Vec<&str> = json["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].as_str().unwrap())
            .collect();
        assert_eq!(
            rule_ids,
            vec![
                "CVE-2024-1234",
                "uv-sbom/license-denied",
                "uv-sbom/yanked-version",
                "uv-sbom/abandoned-package",
                "uv-sbom/python-incompatible",
                "uv-sbom/non-pypi-source",
                "uv-sbom/fresh-release",
            ]
        );
    }

    #[test]
    fn test_format_custom_lockfile_uri_in_artifact_and_every_location() {
        const CUSTOM: &str = "examples/sample-project/uv.lock";
        let m = all_findings_model();
        let custom: Value =
            serde_json::from_str(&SarifFormatter::new(CUSTOM).format(&m).unwrap()).unwrap();
        let default = format_model(&m);

        let run = &custom["runs"][0];
        assert_eq!(run["artifacts"], json!([{ "location": { "uri": CUSTOM } }]));
        let results = run["results"].as_array().unwrap();
        let default_results = default["runs"][0]["results"].as_array().unwrap();
        assert!(!results.is_empty());
        assert_eq!(results.len(), default_results.len());
        for result in results {
            assert_eq!(
                result["locations"],
                json!([{ "physicalLocation": { "artifactLocation": { "uri": CUSTOM } } }])
            );
        }

        let fingerprints = |results: &[Value]| -> Vec<Value> {
            results
                .iter()
                .map(|r| r["partialFingerprints"]["primaryLocationLineHash"].clone())
                .collect()
        };
        assert_eq!(fingerprints(results), fingerprints(default_results));
    }

    /// The official SARIF 2.1.0 JSON schema, vendored so the tests need no
    /// network. Source and version: `tests/fixtures/sarif-schema-2.1.0.json.md`.
    const SARIF_SCHEMA: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/sarif-schema-2.1.0.json"
    ));

    /// Builds a model whose findings leave optional fields out or set the
    /// less common flags: no CVSS score, no fixed version, a malicious
    /// package, a license warning, a yanked reason, and no `requires_python`.
    fn optional_fields_model() -> SbomReadModel {
        use crate::application::read_models::{
            license_compliance_view::*, python_compatibility::*, yanked_package::*,
        };

        let unscored = VulnerabilityView {
            cvss_score: None,
            fixed_version: None,
            description: None,
            severity: SeverityView::Unknown,
            ..vuln("GHSA-xxxx-yyyy-zzzz", "unscored")
        };
        let malicious = VulnerabilityView {
            is_malicious: true,
            ..vuln("MAL-2024-0001", "evil")
        };
        let mut m = model(Some(VulnerabilityReportView {
            actionable: vec![unscored, malicious],
            ..Default::default()
        }));
        m.license_compliance = Some(LicenseComplianceView {
            violations: vec![],
            warnings: vec![LicenseWarningView {
                package_name: "mystery".to_string(),
                package_version: "0.1.0".to_string(),
            }],
            has_violations: false,
            summary: LicenseComplianceSummary {
                violation_count: 0,
                warning_count: 1,
            },
        });
        m.yanked_packages = Some(YankedPackagesReport {
            packages: vec![YankedPackageView {
                name: "old-pkg".to_string(),
                version: "1.0.0".to_string(),
                reason: Some("broken wheel".to_string()),
                is_direct: false,
            }],
        });
        m.python_compatibility = Some(PythonCompatibilityReport {
            target_python: "3.13".to_string(),
            incompatible: vec![PythonIncompatibilityView {
                name: "legacy".to_string(),
                version: "1.0.0".to_string(),
                requires_python: None,
                is_direct: false,
            }],
        });
        m
    }

    /// Formats `model` and parses the output.
    fn format_model(model: &SbomReadModel) -> Value {
        serde_json::from_str(
            &SarifFormatter::new(DEFAULT_LOCKFILE_URI)
                .format(model)
                .unwrap(),
        )
        .unwrap()
    }

    /// Fails with every schema violation if `log` does not conform to SARIF 2.1.0.
    fn assert_conforms_to_sarif_schema(log: &Value) {
        let schema: Value = serde_json::from_str(SARIF_SCHEMA).unwrap();
        let validator = jsonschema::draft4::options()
            .should_validate_formats(true)
            .build(&schema)
            .unwrap();
        let errors: Vec<String> = validator
            .iter_errors(log)
            .map(|e| format!("{}: {e}", e.instance_path()))
            .collect();
        assert!(
            errors.is_empty(),
            "SARIF output violates the 2.1.0 schema:\n{}",
            errors.join("\n")
        );
    }

    #[test]
    fn test_findings_output_conforms_to_sarif_schema() {
        for m in [all_findings_model(), optional_fields_model()] {
            assert_conforms_to_sarif_schema(&format_model(&m));
        }
    }

    #[test]
    fn test_empty_output_conforms_to_sarif_schema() {
        let log = format_model(&model(None));
        assert_eq!(log["runs"][0]["results"], json!([]));
        assert_eq!(log["runs"][0]["tool"]["driver"]["rules"], json!([]));
        assert_conforms_to_sarif_schema(&log);
    }

    /// Checks constraints that GitHub Code Scanning relies on but the schema
    /// does not express: `security-severity` is a number from 0.0 to 10.0
    /// written as a string, every result has a primary fingerprint, and
    /// `ruleIndex` points at the rule named by `ruleId`.
    #[test]
    fn test_findings_output_meets_code_scanning_constraints() {
        for m in [all_findings_model(), optional_fields_model()] {
            let log = format_model(&m);
            let run = &log["runs"][0];
            let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
            let results = run["results"].as_array().unwrap();

            let properties = rules.iter().chain(results).map(|v| &v["properties"]);
            for severity in properties.filter_map(|p| p.get("security-severity")) {
                let text = severity
                    .as_str()
                    .unwrap_or_else(|| panic!("security-severity must be a string: {severity}"));
                let score: f64 = text
                    .parse()
                    .unwrap_or_else(|_| panic!("security-severity is not a number: {text}"));
                assert!((0.0..=10.0).contains(&score), "out of range: {text}");
            }

            for result in results {
                let hash = &result["partialFingerprints"]["primaryLocationLineHash"];
                assert!(hash.is_string(), "missing fingerprint: {result}");
                let index = result["ruleIndex"].as_u64().unwrap() as usize;
                assert_eq!(rules[index]["id"], result["ruleId"]);
            }
        }
    }
}
