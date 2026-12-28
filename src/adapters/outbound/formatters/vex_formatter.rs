//! CycloneDX VEX JSON formatter (#1411, parent #1247).
//!
//! Serializes a [`VexDocument`] read model into a valid CycloneDX 1.7 VEX JSON
//! document. The output is a standalone BOM whose `vulnerabilities[]` entries
//! carry `analysis` objects with state, justification and detail — the
//! vulnerability-centric counterpart of the component-centric SBOM produced by
//! [`CycloneDxFormatter`](super::CycloneDxFormatter).
//!
//! The serialization structs are private to this module; only [`VexFormatter`]
//! and its `format` method are public.

use serde::Serialize;
use uuid::Uuid;

use crate::application::read_models::vex::{VexDocument, VexStatement};
use crate::sbom_generation::domain::package::normalize_name;
use crate::sbom_generation::domain::services::vex_justification_mapper::{
    VexAnalysisState, VexJustification,
};
use crate::shared::Result;

/// Formats a [`VexDocument`] as CycloneDX 1.7 VEX JSON.
#[allow(dead_code)] // WIRE(#1412): remove when CLI --export-vex wiring consumes this
pub struct VexFormatter;

impl VexFormatter {
    #[allow(dead_code)] // WIRE(#1412): remove when CLI --export-vex wiring consumes this
    pub fn new() -> Self {
        Self
    }

    #[allow(dead_code)] // WIRE(#1412): remove when CLI --export-vex wiring consumes this
    pub fn format(&self, doc: &VexDocument) -> Result<String> {
        let component = doc.bom_ref.as_ref().map(|r| VexComponent {
            component_type: "application".to_string(),
            name: doc
                .project_name
                .clone()
                .unwrap_or_else(|| doc.tool_name.clone()),
            bom_ref: r.clone(),
        });
        let bom = VexBom {
            bom_format: "CycloneDX".to_string(),
            spec_version: "1.7".to_string(),
            version: 1,
            serial_number: format!("urn:uuid:{}", Uuid::new_v4()),
            metadata: VexMetadata {
                timestamp: doc.timestamp.clone(),
                tools: vec![VexTool {
                    name: doc.tool_name.clone(),
                    version: doc.tool_version.clone(),
                }],
                component,
            },
            vulnerabilities: doc.statements.iter().map(build_vulnerability).collect(),
        };

        serde_json::to_string_pretty(&bom).map_err(Into::into)
    }
}

impl Default for VexFormatter {
    fn default() -> Self {
        Self::new()
    }
}

#[allow(dead_code)] // WIRE(#1412): remove when CLI --export-vex wiring consumes this
fn build_vulnerability(stmt: &VexStatement) -> VexVulnerability {
    let mut affects = Vec::new();
    if let (Some(pkg), Some(ver)) = (&stmt.affected_package, &stmt.affected_version) {
        affects.push(VexAffect {
            bom_ref: format!("pkg:pypi/{}@{ver}", normalize_name(pkg)),
        });
    }

    VexVulnerability {
        id: stmt.vulnerability_id.clone(),
        analysis: VexAnalysis {
            state: state_token(stmt.state),
            justification: stmt.justification.map(justification_token),
            detail: stmt.detail.clone(),
        },
        affects: if affects.is_empty() {
            None
        } else {
            Some(affects)
        },
    }
}

#[allow(dead_code)] // WIRE(#1412): remove when CLI --export-vex wiring consumes this
fn state_token(state: VexAnalysisState) -> String {
    match state {
        VexAnalysisState::NotAffected => "not_affected",
        VexAnalysisState::Exploitable => "exploitable",
        VexAnalysisState::InTriage => "in_triage",
        VexAnalysisState::FalsePositive => "false_positive",
        VexAnalysisState::Resolved => "resolved",
    }
    .to_string()
}

#[allow(dead_code)] // WIRE(#1412): remove when CLI --export-vex wiring consumes this
fn justification_token(j: VexJustification) -> String {
    match j {
        VexJustification::CodeNotPresent => "code_not_present",
        VexJustification::CodeNotReachable => "code_not_reachable",
        VexJustification::RequiresConfiguration => "requires_configuration",
        VexJustification::RequiresDependency => "requires_dependency",
        VexJustification::RequiresEnvironment => "requires_environment",
        VexJustification::ProtectedByCompiler => "protected_by_compiler",
        VexJustification::ProtectedAtRuntime => "protected_at_runtime",
        VexJustification::ProtectedAtPerimeter => "protected_at_perimeter",
        VexJustification::ProtectedByMitigatingControl => "protected_by_mitigating_control",
    }
    .to_string()
}

// --- Private serialization structs ---
// WIRE(#1412): remove all #[allow(dead_code)] below when CLI --export-vex wiring consumes VexFormatter

#[allow(dead_code)]
#[derive(Debug, Serialize)]
struct VexBom {
    #[serde(rename = "bomFormat")]
    bom_format: String,
    #[serde(rename = "specVersion")]
    spec_version: String,
    version: u32,
    #[serde(rename = "serialNumber")]
    serial_number: String,
    metadata: VexMetadata,
    vulnerabilities: Vec<VexVulnerability>,
}

#[allow(dead_code)]
#[derive(Debug, Serialize)]
struct VexMetadata {
    timestamp: String,
    tools: Vec<VexTool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    component: Option<VexComponent>,
}

#[allow(dead_code)]
#[derive(Debug, Serialize)]
struct VexComponent {
    #[serde(rename = "type")]
    component_type: String,
    name: String,
    #[serde(rename = "bom-ref")]
    bom_ref: String,
}

#[allow(dead_code)]
#[derive(Debug, Serialize)]
struct VexTool {
    name: String,
    version: String,
}

#[allow(dead_code)]
#[derive(Debug, Serialize)]
struct VexVulnerability {
    id: String,
    analysis: VexAnalysis,
    #[serde(skip_serializing_if = "Option::is_none")]
    affects: Option<Vec<VexAffect>>,
}

#[allow(dead_code)]
#[derive(Debug, Serialize)]
struct VexAnalysis {
    state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    justification: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
}

#[allow(dead_code)]
#[derive(Debug, Serialize)]
struct VexAffect {
    #[serde(rename = "ref")]
    bom_ref: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::read_models::vex::VexStatementSource;
    use serde_json::Value;

    /// The official CycloneDX 1.7 JSON schema (same as CycloneDxFormatter).
    const CYCLONEDX_SCHEMA: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/bom-1.7.schema.json"
    ));
    const SPDX_SCHEMA: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/spdx.schema.json"
    ));
    const JSF_SCHEMA: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/jsf-0.82.schema.json"
    ));
    const CRYPTOGRAPHY_DEFS_SCHEMA: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/cryptography-defs.schema.json"
    ));

    struct VendoredSchemaRetriever;

    impl jsonschema::Retrieve for VendoredSchemaRetriever {
        fn retrieve(
            &self,
            uri: &jsonschema::Uri<String>,
        ) -> std::result::Result<Value, Box<dyn std::error::Error + Send + Sync>> {
            let schema = if uri.as_str().ends_with("spdx.schema.json") {
                SPDX_SCHEMA
            } else if uri.as_str().ends_with("jsf-0.82.schema.json") {
                JSF_SCHEMA
            } else if uri.as_str().ends_with("cryptography-defs.schema.json") {
                CRYPTOGRAPHY_DEFS_SCHEMA
            } else {
                return Err(format!("unexpected schema reference: {uri}").into());
            };
            Ok(serde_json::from_str(schema)?)
        }
    }

    fn assert_conforms_to_cyclonedx_schema(bom: &Value) {
        let schema: Value = serde_json::from_str(CYCLONEDX_SCHEMA).unwrap();
        let validator = jsonschema::draft7::options()
            .with_retriever(VendoredSchemaRetriever)
            .should_validate_formats(true)
            .build(&schema)
            .unwrap();
        let errors: Vec<String> = validator
            .iter_errors(bom)
            .map(|e| format!("{}: {e}", e.instance_path()))
            .collect();
        assert!(
            errors.is_empty(),
            "VEX output violates the CycloneDX 1.7 schema:\n{}",
            errors.join("\n")
        );
    }

    fn make_doc(statements: Vec<VexStatement>) -> VexDocument {
        VexDocument {
            tool_name: "uv-sbom".to_string(),
            tool_version: "4.4.0".to_string(),
            timestamp: "2026-12-28T00:00:00Z".to_string(),
            project_name: Some("my-project".to_string()),
            bom_ref: Some("urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79".to_string()),
            statements,
        }
    }

    #[test]
    fn test_empty_document_produces_valid_json() {
        let formatter = VexFormatter::new();
        let doc = make_doc(vec![]);
        let json_str = formatter.format(&doc).unwrap();
        let parsed: Value = serde_json::from_str(&json_str).unwrap();

        assert_eq!(parsed["bomFormat"], "CycloneDX");
        assert_eq!(parsed["specVersion"], "1.7");
        assert_eq!(parsed["version"], 1);
        assert!(parsed["serialNumber"]
            .as_str()
            .unwrap()
            .starts_with("urn:uuid:"));
        assert_eq!(parsed["metadata"]["tools"][0]["name"], "uv-sbom");
        assert_eq!(parsed["metadata"]["tools"][0]["version"], "4.4.0");
        assert_eq!(parsed["metadata"]["timestamp"], "2026-12-28T00:00:00Z");
        assert!(parsed["vulnerabilities"].as_array().unwrap().is_empty());
    }

    #[test]
    fn test_empty_document_conforms_to_schema() {
        let formatter = VexFormatter::new();
        let doc = make_doc(vec![]);
        let json_str = formatter.format(&doc).unwrap();
        let parsed: Value = serde_json::from_str(&json_str).unwrap();
        assert_conforms_to_cyclonedx_schema(&parsed);
    }

    #[test]
    fn test_not_affected_with_justification() {
        let formatter = VexFormatter::new();
        let doc = make_doc(vec![VexStatement {
            vulnerability_id: "CVE-2024-1234".to_string(),
            affected_package: None,
            affected_version: None,
            state: VexAnalysisState::NotAffected,
            justification: Some(VexJustification::CodeNotReachable),
            detail: Some("code path not reachable from our API".to_string()),
            source: VexStatementSource::IgnoreCves,
        }]);
        let json_str = formatter.format(&doc).unwrap();
        let parsed: Value = serde_json::from_str(&json_str).unwrap();

        let vuln = &parsed["vulnerabilities"][0];
        assert_eq!(vuln["id"], "CVE-2024-1234");
        assert_eq!(vuln["analysis"]["state"], "not_affected");
        assert_eq!(vuln["analysis"]["justification"], "code_not_reachable");
        assert_eq!(
            vuln["analysis"]["detail"],
            "code path not reachable from our API"
        );
        assert!(vuln["affects"].is_null());
    }

    #[test]
    fn test_false_positive_state() {
        let formatter = VexFormatter::new();
        let doc = make_doc(vec![VexStatement {
            vulnerability_id: "CVE-2024-5678".to_string(),
            affected_package: None,
            affected_version: None,
            state: VexAnalysisState::FalsePositive,
            justification: None,
            detail: Some("wrong CPE match".to_string()),
            source: VexStatementSource::IgnoreCves,
        }]);
        let json_str = formatter.format(&doc).unwrap();
        let parsed: Value = serde_json::from_str(&json_str).unwrap();

        let vuln = &parsed["vulnerabilities"][0];
        assert_eq!(vuln["analysis"]["state"], "false_positive");
        assert!(vuln["analysis"]["justification"].is_null());
    }

    #[test]
    fn test_baseline_statement_with_affects() {
        let formatter = VexFormatter::new();
        let doc = make_doc(vec![VexStatement {
            vulnerability_id: "CVE-2024-9999".to_string(),
            affected_package: Some("requests".to_string()),
            affected_version: Some("2.31.0".to_string()),
            state: VexAnalysisState::NotAffected,
            justification: None,
            detail: None,
            source: VexStatementSource::Baseline,
        }]);
        let json_str = formatter.format(&doc).unwrap();
        let parsed: Value = serde_json::from_str(&json_str).unwrap();

        let vuln = &parsed["vulnerabilities"][0];
        assert_eq!(vuln["affects"][0]["ref"], "pkg:pypi/requests@2.31.0");
        assert!(vuln["analysis"]["justification"].is_null());
        assert!(vuln["analysis"]["detail"].is_null());
    }

    #[test]
    fn test_multiple_statements_conforms_to_schema() {
        let formatter = VexFormatter::new();
        let doc = make_doc(vec![
            VexStatement {
                vulnerability_id: "CVE-2024-001".to_string(),
                affected_package: None,
                affected_version: None,
                state: VexAnalysisState::NotAffected,
                justification: Some(VexJustification::CodeNotPresent),
                detail: Some("module not included".to_string()),
                source: VexStatementSource::IgnoreCves,
            },
            VexStatement {
                vulnerability_id: "CVE-2024-002".to_string(),
                affected_package: Some("flask".to_string()),
                affected_version: Some("2.3.0".to_string()),
                state: VexAnalysisState::NotAffected,
                justification: None,
                detail: None,
                source: VexStatementSource::Baseline,
            },
            VexStatement {
                vulnerability_id: "CVE-2024-003".to_string(),
                affected_package: None,
                affected_version: None,
                state: VexAnalysisState::FalsePositive,
                justification: None,
                detail: Some("false positive: wrong package".to_string()),
                source: VexStatementSource::IgnoreCves,
            },
        ]);
        let json_str = formatter.format(&doc).unwrap();
        let parsed: Value = serde_json::from_str(&json_str).unwrap();

        assert_eq!(parsed["vulnerabilities"].as_array().unwrap().len(), 3);
        assert_conforms_to_cyclonedx_schema(&parsed);
    }

    #[test]
    fn test_all_justification_tokens() {
        let justifications = [
            (VexJustification::CodeNotPresent, "code_not_present"),
            (VexJustification::CodeNotReachable, "code_not_reachable"),
            (
                VexJustification::RequiresConfiguration,
                "requires_configuration",
            ),
            (VexJustification::RequiresDependency, "requires_dependency"),
            (
                VexJustification::RequiresEnvironment,
                "requires_environment",
            ),
            (
                VexJustification::ProtectedByCompiler,
                "protected_by_compiler",
            ),
            (VexJustification::ProtectedAtRuntime, "protected_at_runtime"),
            (
                VexJustification::ProtectedAtPerimeter,
                "protected_at_perimeter",
            ),
            (
                VexJustification::ProtectedByMitigatingControl,
                "protected_by_mitigating_control",
            ),
        ];
        for (j, expected) in justifications {
            assert_eq!(justification_token(j), expected);
        }
    }

    #[test]
    fn test_all_state_tokens() {
        let states = [
            (VexAnalysisState::NotAffected, "not_affected"),
            (VexAnalysisState::Exploitable, "exploitable"),
            (VexAnalysisState::InTriage, "in_triage"),
            (VexAnalysisState::FalsePositive, "false_positive"),
            (VexAnalysisState::Resolved, "resolved"),
        ];
        for (s, expected) in states {
            assert_eq!(state_token(s), expected);
        }
    }

    #[test]
    fn test_bom_ref_emitted_as_metadata_component() {
        let formatter = VexFormatter::new();
        let doc = make_doc(vec![]);
        let json_str = formatter.format(&doc).unwrap();
        let parsed: Value = serde_json::from_str(&json_str).unwrap();

        let component = &parsed["metadata"]["component"];
        assert_eq!(component["type"], "application");
        assert_eq!(component["name"], "my-project");
        assert_eq!(
            component["bom-ref"],
            "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"
        );
    }

    #[test]
    fn test_no_bom_ref_omits_metadata_component() {
        let formatter = VexFormatter::new();
        let doc = VexDocument {
            tool_name: "uv-sbom".to_string(),
            tool_version: "4.4.0".to_string(),
            timestamp: "2026-12-28T00:00:00Z".to_string(),
            project_name: None,
            bom_ref: None,
            statements: vec![],
        };
        let json_str = formatter.format(&doc).unwrap();
        let parsed: Value = serde_json::from_str(&json_str).unwrap();

        assert!(parsed["metadata"].get("component").is_none());
    }

    #[test]
    fn test_project_name_none_falls_back_to_tool_name() {
        let formatter = VexFormatter::new();
        let doc = VexDocument {
            tool_name: "uv-sbom".to_string(),
            tool_version: "4.4.0".to_string(),
            timestamp: "2026-12-28T00:00:00Z".to_string(),
            project_name: None,
            bom_ref: Some("urn:uuid:test".to_string()),
            statements: vec![],
        };
        let json_str = formatter.format(&doc).unwrap();
        let parsed: Value = serde_json::from_str(&json_str).unwrap();

        assert_eq!(parsed["metadata"]["component"]["name"], "uv-sbom");
    }

    #[test]
    fn test_affects_purl_normalizes_package_name() {
        let formatter = VexFormatter::new();
        let doc = make_doc(vec![VexStatement {
            vulnerability_id: "CVE-2024-0001".to_string(),
            affected_package: Some("Foo_Bar.Baz".to_string()),
            affected_version: Some("1.0.0".to_string()),
            state: VexAnalysisState::NotAffected,
            justification: None,
            detail: None,
            source: VexStatementSource::Baseline,
        }]);
        let json_str = formatter.format(&doc).unwrap();
        let parsed: Value = serde_json::from_str(&json_str).unwrap();

        assert_eq!(
            parsed["vulnerabilities"][0]["affects"][0]["ref"],
            "pkg:pypi/foo-bar-baz@1.0.0"
        );
    }

    #[test]
    fn test_not_affected_without_justification_no_detail() {
        let formatter = VexFormatter::new();
        let doc = make_doc(vec![VexStatement {
            vulnerability_id: "CVE-2024-0001".to_string(),
            affected_package: None,
            affected_version: None,
            state: VexAnalysisState::NotAffected,
            justification: None,
            detail: None,
            source: VexStatementSource::IgnoreCves,
        }]);
        let json_str = formatter.format(&doc).unwrap();
        let parsed: Value = serde_json::from_str(&json_str).unwrap();

        let analysis = &parsed["vulnerabilities"][0]["analysis"];
        assert_eq!(analysis["state"], "not_affected");
        assert!(analysis.get("justification").is_none());
        assert!(analysis.get("detail").is_none());
    }
}
