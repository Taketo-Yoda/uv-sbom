mod fingerprint;
mod rules;
mod schema;
mod vulnerability;

use crate::application::ports::SbomFormatter;
use crate::application::read_models::SbomReadModel;
use crate::shared::Result;
use rules::RuleRegistry;
use schema::{Artifact, Driver, Run, SarifLog, Tool};

const SARIF_VERSION: &str = "2.1.0";
const SARIF_SCHEMA_URI: &str =
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json";
const INFORMATION_URI: &str = "https://github.com/Taketo-Yoda/uv-sbom";

/// Formats findings as SARIF 2.1.0 JSON for code scanning platforms.
///
/// Unlike the other `SbomFormatter` implementations, the output lists findings
/// rather than components: each finding becomes a result located in `uv.lock`,
/// referring to a rule definition. So far, it covers vulnerabilities only.
pub struct SarifFormatter;

impl SarifFormatter {
    /// Creates a new `SarifFormatter`.
    #[allow(dead_code)] // WIRE(#1315): remove when FormatterFactory constructs SarifFormatter
    pub fn new() -> Self {
        Self
    }
}

impl Default for SarifFormatter {
    fn default() -> Self {
        Self::new()
    }
}

impl SbomFormatter for SarifFormatter {
    fn format(&self, model: &SbomReadModel) -> Result<String> {
        let mut rules = RuleRegistry::default();
        let results = model
            .vulnerabilities
            .as_ref()
            .map(|report| vulnerability::build_results(report, &mut rules))
            .unwrap_or_default();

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
                artifacts: vec![Artifact::lockfile()],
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
        SbomMetadataView, SeverityView, VulnerabilityReportView, VulnerabilityView,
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
            explain_view: None,
            dependency_tree: None,
            baseline_suppressed_count: 0,
            applied_group_filter: vec![],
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
        let json = SarifFormatter::new().format(&model(Some(report))).unwrap();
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
        let unchecked = SarifFormatter::new().format(&model(None)).unwrap();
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
}
