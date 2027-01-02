mod builders;
mod schema;
use schema::*;

use crate::application::ports::SbomFormatter;
use crate::application::read_models::SbomReadModel;
use crate::shared::Result;

/// CycloneDxFormatter adapter for generating CycloneDX 1.7 JSON format
///
/// This adapter implements the SbomFormatter port for CycloneDX format.
pub struct CycloneDxFormatter;

impl CycloneDxFormatter {
    pub fn new() -> Self {
        Self
    }
}

impl Default for CycloneDxFormatter {
    fn default() -> Self {
        Self::new()
    }
}

impl SbomFormatter for CycloneDxFormatter {
    fn format(&self, model: &SbomReadModel) -> Result<String> {
        let properties = model
            .license_compliance
            .as_ref()
            .map(builders::property::from_license_compliance);

        let bom = Bom {
            bom_format: "CycloneDX".to_string(),
            spec_version: "1.7".to_string(),
            version: 1,
            serial_number: model.metadata.serial_number.clone(),
            metadata: builders::metadata::build(&model.metadata),
            components: builders::component::build_all(&model.components),
            dependencies: model.dependencies.as_ref().map(builders::dependency::build),
            vulnerabilities: model.vulnerabilities.as_ref().map(|v| {
                builders::vulnerability::build_all(
                    v,
                    model.resolution_guide.as_ref(),
                    model.upgrade_recommendations.as_ref(),
                )
            }),
            properties,
        };

        serde_json::to_string_pretty(&bom).map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::read_models::{
        ComponentView, DependencyView, GenerationContext, LicenseView, SbomMetadataView,
        SeverityView, VulnerabilityReportView, VulnerabilitySummary, VulnerabilityView,
    };
    use std::collections::HashMap;

    fn create_test_read_model() -> SbomReadModel {
        SbomReadModel {
            metadata: SbomMetadataView {
                timestamp: "2024-01-01T00:00:00Z".to_string(),
                tool_name: "uv-sbom".to_string(),
                tool_version: "1.0.0".to_string(),
                serial_number: "urn:uuid:test-123".to_string(),
                component: None,
                generation_context: GenerationContext::default(),
            },
            components: vec![
                ComponentView {
                    bom_ref: "pkg:pypi/requests@2.31.0".to_string(),
                    name: "requests".to_string(),
                    version: "2.31.0".to_string(),
                    purl: "pkg:pypi/requests@2.31.0".to_string(),
                    license: Some(LicenseView {
                        spdx_id: Some("Apache-2.0".to_string()),
                        name: "Apache License 2.0".to_string(),
                    }),
                    description: Some("HTTP library".to_string()),
                    sha256_hash: None,
                    is_direct_dependency: true,
                },
                ComponentView {
                    bom_ref: "pkg:pypi/numpy@1.24.0".to_string(),
                    name: "numpy".to_string(),
                    version: "1.24.0".to_string(),
                    purl: "pkg:pypi/numpy@1.24.0".to_string(),
                    license: None,
                    description: Some("Array library".to_string()),
                    sha256_hash: None,
                    is_direct_dependency: false,
                },
            ],
            dependencies: None,
            vulnerabilities: None,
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

    #[test]
    fn test_format_basic() {
        let model = create_test_read_model();
        let formatter = CycloneDxFormatter::new();

        let result = formatter.format(&model);

        assert!(result.is_ok());
        let json = result.unwrap();
        assert!(json.contains("\"bomFormat\": \"CycloneDX\""));
        assert!(json.contains("\"specVersion\": \"1.7\""));
        assert!(json.contains("\"serialNumber\": \"urn:uuid:test-123\""));
        assert!(json.contains("\"name\": \"uv-sbom\""));
        assert!(json.contains("requests"));
        assert!(json.contains("numpy"));
    }

    #[test]
    fn test_format_with_dependencies() {
        let mut model = create_test_read_model();
        let mut transitive = HashMap::new();
        transitive.insert(
            "pkg:pypi/requests@2.31.0".to_string(),
            vec!["pkg:pypi/urllib3@1.26.0".to_string()],
        );

        model.dependencies = Some(DependencyView {
            direct: vec!["pkg:pypi/requests@2.31.0".to_string()],
            transitive,
        });

        let formatter = CycloneDxFormatter::new();
        let result = formatter.format(&model);

        assert!(result.is_ok());
        let json = result.unwrap();
        assert!(json.contains("\"dependencies\""));
        assert!(json.contains("\"dependsOn\""));
        assert!(json.contains("urllib3"));
    }

    #[test]
    fn test_format_with_vulnerabilities() {
        let mut model = create_test_read_model();
        model.vulnerabilities = Some(VulnerabilityReportView {
            actionable: vec![VulnerabilityView {
                bom_ref: "vuln-001".to_string(),
                id: "CVE-2024-1234".to_string(),
                affected_component: "pkg:pypi/requests@2.31.0".to_string(),
                affected_component_name: "requests".to_string(),
                affected_version: "2.31.0".to_string(),
                cvss_score: Some(7.5),
                cvss_vector: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H".to_string()),
                severity: SeverityView::High,
                fixed_version: Some("2.32.0".to_string()),
                description: Some("Test vulnerability".to_string()),
                source_url: Some("https://nvd.nist.gov/vuln/detail/CVE-2024-1234".to_string()),
                epss_percentile: None,
                in_kev: None,
                is_malicious: false,
            }],
            informational: vec![],
            summary: VulnerabilitySummary {
                total_count: 1,
                affected_package_count: 1,
            },
        });

        let formatter = CycloneDxFormatter::new();
        let result = formatter.format(&model);

        assert!(result.is_ok());
        let json = result.unwrap();
        assert!(json.contains("\"vulnerabilities\""));
        assert!(json.contains("CVE-2024-1234"));
        assert!(json.contains("\"severity\": \"high\""));
        assert!(json.contains("\"score\": 7.5"));
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            parsed["vulnerabilities"][0]["description"],
            "Test vulnerability"
        );
    }

    #[test]
    fn test_format_with_license_spdx_id() {
        let model = create_test_read_model();
        let formatter = CycloneDxFormatter::new();

        let result = formatter.format(&model);

        assert!(result.is_ok());
        let json = result.unwrap();
        assert!(json.contains("\"licenses\""));
        // When SPDX ID is present, only id is output (no name)
        assert!(json.contains("\"id\": \"Apache-2.0\""));
        assert!(!json.contains("\"name\": \"Apache License 2.0\""));
    }

    #[test]
    fn test_format_with_license_fallback_to_name() {
        let mut model = create_test_read_model();
        model.components[0].license = Some(LicenseView {
            spdx_id: None,
            name: "Some Proprietary License".to_string(),
        });
        let formatter = CycloneDxFormatter::new();

        let result = formatter.format(&model);

        assert!(result.is_ok());
        let json = result.unwrap();
        assert!(json.contains("\"name\": \"Some Proprietary License\""));
        assert!(!json.contains("\"id\""));
    }

    #[test]
    fn test_format_with_group_field() {
        let model = create_test_read_model();
        let formatter = CycloneDxFormatter::new();

        let result = formatter.format(&model);

        assert!(result.is_ok());
        let json = result.unwrap();
        assert!(json.contains("\"group\": \"pypi\""));
    }

    #[test]
    fn test_format_with_bom_ref_field() {
        let model = create_test_read_model();
        let formatter = CycloneDxFormatter::new();

        let result = formatter.format(&model);

        assert!(result.is_ok());
        let json = result.unwrap();
        assert!(json.contains("\"bom-ref\": \"pkg:pypi/requests@2.31.0\""));
    }

    // ============================================================
    // Resolution guide property tests
    // ============================================================

    #[test]
    fn test_format_with_resolution_guide_properties() {
        use crate::application::read_models::{
            IntroducedByView, ResolutionEntryView, ResolutionGuideView,
        };

        let mut model = create_test_read_model();
        model.vulnerabilities = Some(VulnerabilityReportView {
            actionable: vec![VulnerabilityView {
                bom_ref: "vuln-001".to_string(),
                id: "CVE-2024-1234".to_string(),
                affected_component: "pkg:pypi/requests@2.31.0".to_string(),
                affected_component_name: "requests".to_string(),
                affected_version: "2.31.0".to_string(),
                cvss_score: Some(7.5),
                cvss_vector: None,
                severity: SeverityView::High,
                fixed_version: Some("2.32.0".to_string()),
                description: None,
                source_url: None,
                epss_percentile: None,
                in_kev: None,
                is_malicious: false,
            }],
            informational: vec![],
            summary: VulnerabilitySummary {
                total_count: 1,
                affected_package_count: 1,
            },
        });

        model.resolution_guide = Some(ResolutionGuideView {
            entries: vec![ResolutionEntryView {
                vulnerable_package: "requests".to_string(),
                current_version: "2.31.0".to_string(),
                fixed_version: Some("2.32.0".to_string()),
                version_jump: None,
                severity: SeverityView::High,
                vulnerability_id: "CVE-2024-1234".to_string(),
                introduced_by: vec![IntroducedByView {
                    package_name: "my-app".to_string(),
                    version: "1.0.0".to_string(),
                }],
                dependency_chains: vec![],
                epss_percentile: None,
                in_kev: None,
            }],
        });

        let formatter = CycloneDxFormatter::new();
        let json = formatter.format(&model).unwrap();

        assert!(json.contains("\"uv-sbom:introduced-by\""));
        assert!(json.contains("my-app@1.0.0"));
    }

    #[test]
    fn test_format_with_resolution_guide_multiple_introduced_by() {
        use crate::application::read_models::{
            IntroducedByView, ResolutionEntryView, ResolutionGuideView,
        };

        let mut model = create_test_read_model();
        model.vulnerabilities = Some(VulnerabilityReportView {
            actionable: vec![VulnerabilityView {
                bom_ref: "vuln-001".to_string(),
                id: "CVE-2024-1234".to_string(),
                affected_component: "pkg:pypi/requests@2.31.0".to_string(),
                affected_component_name: "requests".to_string(),
                affected_version: "2.31.0".to_string(),
                cvss_score: Some(7.5),
                cvss_vector: None,
                severity: SeverityView::High,
                fixed_version: Some("2.32.0".to_string()),
                description: None,
                source_url: None,
                epss_percentile: None,
                in_kev: None,
                is_malicious: false,
            }],
            informational: vec![],
            summary: VulnerabilitySummary {
                total_count: 1,
                affected_package_count: 1,
            },
        });

        model.resolution_guide = Some(ResolutionGuideView {
            entries: vec![ResolutionEntryView {
                vulnerable_package: "requests".to_string(),
                current_version: "2.31.0".to_string(),
                fixed_version: Some("2.32.0".to_string()),
                version_jump: None,
                severity: SeverityView::High,
                vulnerability_id: "CVE-2024-1234".to_string(),
                introduced_by: vec![
                    IntroducedByView {
                        package_name: "my-app".to_string(),
                        version: "1.0.0".to_string(),
                    },
                    IntroducedByView {
                        package_name: "other-app".to_string(),
                        version: "2.0.0".to_string(),
                    },
                ],
                dependency_chains: vec![],
                epss_percentile: None,
                in_kev: None,
            }],
        });

        let formatter = CycloneDxFormatter::new();
        let json = formatter.format(&model).unwrap();

        assert!(json.contains("my-app@1.0.0"));
        assert!(json.contains("other-app@2.0.0"));
    }

    // ============================================================
    // Hash tests
    // ============================================================

    #[test]
    fn test_format_with_hashes() {
        let mut model = create_test_read_model();
        model.components[0].sha256_hash =
            Some("942c5a758f98d790eaed1a29cb6eefc7ffb0d1cf7af05c3d2791656dbd6ad1e1".to_string());

        let formatter = CycloneDxFormatter::new();
        let json = formatter.format(&model).unwrap();

        assert!(json.contains("\"hashes\""));
        assert!(json.contains("\"alg\": \"SHA-256\""));
        assert!(json.contains(
            "\"content\": \"942c5a758f98d790eaed1a29cb6eefc7ffb0d1cf7af05c3d2791656dbd6ad1e1\""
        ));
    }

    #[test]
    fn test_format_without_hashes_omits_field() {
        let model = create_test_read_model();
        let formatter = CycloneDxFormatter::new();
        let json = formatter.format(&model).unwrap();

        // Components without sha256_hash should not have hashes field
        assert!(!json.contains("\"hashes\""));
    }

    // ============================================================
    // Metadata component tests
    // ============================================================

    #[test]
    fn test_format_with_metadata_component() {
        use crate::application::read_models::MetadataComponentView;

        let mut model = create_test_read_model();
        model.metadata.component = Some(MetadataComponentView {
            name: "my-project".to_string(),
            version: "1.0.0".to_string(),
        });

        let formatter = CycloneDxFormatter::new();
        let json = formatter.format(&model).unwrap();

        assert!(json.contains("\"type\": \"application\""));
        assert!(json.contains("\"bom-ref\": \"my-project-1.0.0\""));
        assert!(json.contains("\"name\": \"my-project\""));
        assert!(json.contains("\"version\": \"1.0.0\""));
    }

    #[test]
    fn test_format_without_metadata_component() {
        let model = create_test_read_model();
        let formatter = CycloneDxFormatter::new();
        let json = formatter.format(&model).unwrap();

        // metadata should not contain component field when None
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(parsed["metadata"]["component"].is_null());
    }

    #[test]
    fn test_format_vulnerability_no_resolution_guide() {
        let mut model = create_test_read_model();
        model.vulnerabilities = Some(VulnerabilityReportView {
            actionable: vec![VulnerabilityView {
                bom_ref: "vuln-001".to_string(),
                id: "CVE-2024-1234".to_string(),
                affected_component: "pkg:pypi/requests@2.31.0".to_string(),
                affected_component_name: "requests".to_string(),
                affected_version: "2.31.0".to_string(),
                cvss_score: Some(7.5),
                cvss_vector: None,
                severity: SeverityView::High,
                fixed_version: Some("2.32.0".to_string()),
                description: None,
                source_url: None,
                epss_percentile: None,
                in_kev: None,
                is_malicious: false,
            }],
            informational: vec![],
            summary: VulnerabilitySummary {
                total_count: 1,
                affected_package_count: 1,
            },
        });

        let formatter = CycloneDxFormatter::new();
        let json = formatter.format(&model).unwrap();

        // No properties field when no resolution guide
        assert!(!json.contains("\"uv-sbom:introduced-by\""));
        // No description key when OSV supplied no summary
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(parsed["vulnerabilities"][0]
            .as_object()
            .unwrap()
            .get("description")
            .is_none());
    }

    // ============================================================
    // Upgrade recommendation property tests
    // ============================================================

    #[test]
    fn test_format_with_upgrade_recommendation_upgradable() {
        use crate::application::read_models::{UpgradeEntryView, UpgradeRecommendationView};

        let mut model = create_test_read_model();
        model.vulnerabilities = Some(VulnerabilityReportView {
            actionable: vec![VulnerabilityView {
                bom_ref: "vuln-001".to_string(),
                id: "CVE-2024-1234".to_string(),
                affected_component: "pkg:pypi/requests@2.31.0".to_string(),
                affected_component_name: "requests".to_string(),
                affected_version: "2.31.0".to_string(),
                cvss_score: Some(7.5),
                cvss_vector: None,
                severity: SeverityView::High,
                fixed_version: Some("2.32.0".to_string()),
                description: None,
                source_url: None,
                epss_percentile: None,
                in_kev: None,
                is_malicious: false,
            }],
            informational: vec![],
            summary: VulnerabilitySummary {
                total_count: 1,
                affected_package_count: 1,
            },
        });
        model.upgrade_recommendations = Some(UpgradeRecommendationView {
            entries: vec![UpgradeEntryView::Upgradable {
                direct_dep: "requests".to_string(),
                target_version: "2.32.3".to_string(),
                transitive_dep: "urllib3".to_string(),
                resolved_version: "2.2.1".to_string(),
                vulnerability_id: "CVE-2024-1234".to_string(),
                version_jump: None,
            }],
        });

        let formatter = CycloneDxFormatter::new();
        let json = formatter.format(&model).unwrap();

        assert!(json.contains("\"uv-sbom:recommended-action\""));
        assert!(json.contains("\"upgrade requests to 2.32.3\""));
        assert!(json.contains("\"uv-sbom:resolved-version\""));
        assert!(json.contains("\"urllib3@2.2.1\""));
    }

    #[test]
    fn test_format_with_upgrade_recommendation_unresolvable() {
        use crate::application::read_models::{UpgradeEntryView, UpgradeRecommendationView};

        let mut model = create_test_read_model();
        model.vulnerabilities = Some(VulnerabilityReportView {
            actionable: vec![VulnerabilityView {
                bom_ref: "vuln-001".to_string(),
                id: "CVE-2024-1234".to_string(),
                affected_component: "pkg:pypi/requests@2.31.0".to_string(),
                affected_component_name: "requests".to_string(),
                affected_version: "2.31.0".to_string(),
                cvss_score: Some(7.5),
                cvss_vector: None,
                severity: SeverityView::High,
                fixed_version: Some("2.32.0".to_string()),
                description: None,
                source_url: None,
                epss_percentile: None,
                in_kev: None,
                is_malicious: false,
            }],
            informational: vec![],
            summary: VulnerabilitySummary {
                total_count: 1,
                affected_package_count: 1,
            },
        });
        model.upgrade_recommendations = Some(UpgradeRecommendationView {
            entries: vec![UpgradeEntryView::Unresolvable {
                direct_dep_name: "requests".to_string(),
                transitive_dep_name: "urllib3".to_string(),
                fixed_version: "2.0.7".to_string(),
                reason: "no compatible version available".to_string(),
                vulnerability_id: "CVE-2024-1234".to_string(),
                constraint_suggestion: None,
            }],
        });

        let formatter = CycloneDxFormatter::new();
        let json = formatter.format(&model).unwrap();

        assert!(json.contains("\"uv-sbom:recommended-action\""));
        assert!(json.contains("\"cannot resolve: no compatible version available\""));
        assert!(!json.contains("\"uv-sbom:resolved-version\""));
    }

    #[test]
    fn test_format_without_upgrade_recommendations_no_extra_properties() {
        let mut model = create_test_read_model();
        model.vulnerabilities = Some(VulnerabilityReportView {
            actionable: vec![VulnerabilityView {
                bom_ref: "vuln-001".to_string(),
                id: "CVE-2024-1234".to_string(),
                affected_component: "pkg:pypi/requests@2.31.0".to_string(),
                affected_component_name: "requests".to_string(),
                affected_version: "2.31.0".to_string(),
                cvss_score: Some(7.5),
                cvss_vector: None,
                severity: SeverityView::High,
                fixed_version: Some("2.32.0".to_string()),
                description: None,
                source_url: None,
                epss_percentile: None,
                in_kev: None,
                is_malicious: false,
            }],
            informational: vec![],
            summary: VulnerabilitySummary {
                total_count: 1,
                affected_package_count: 1,
            },
        });
        // upgrade_recommendations is None

        let formatter = CycloneDxFormatter::new();
        let json = formatter.format(&model).unwrap();

        assert!(!json.contains("\"uv-sbom:recommended-action\""));
        assert!(!json.contains("\"uv-sbom:resolved-version\""));
    }

    // ============================================================
    // Malicious-package advisory type tests
    // ============================================================

    fn malicious_vulnerability() -> VulnerabilityView {
        VulnerabilityView {
            bom_ref: "vuln-mal".to_string(),
            id: "MAL-2024-1234".to_string(),
            affected_component: "pkg:pypi/evil-pkg@1.0.0".to_string(),
            affected_component_name: "evil-pkg".to_string(),
            affected_version: "1.0.0".to_string(),
            cvss_score: None,
            cvss_vector: None,
            severity: SeverityView::None,
            fixed_version: None,
            description: Some("Malicious code in evil-pkg".to_string()),
            source_url: None,
            epss_percentile: None,
            in_kev: None,
            is_malicious: true,
        }
    }

    fn report_with(actionable: Vec<VulnerabilityView>) -> VulnerabilityReportView {
        let total_count = actionable.len();
        VulnerabilityReportView {
            actionable,
            informational: vec![],
            summary: VulnerabilitySummary {
                total_count,
                affected_package_count: total_count,
            },
        }
    }

    #[test]
    fn test_format_malicious_vulnerability_has_advisory_type_property() {
        let mut model = create_test_read_model();
        model.vulnerabilities = Some(report_with(vec![malicious_vulnerability()]));

        let json = CycloneDxFormatter::new().format(&model).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();

        let vuln = &parsed["vulnerabilities"][0];
        assert_eq!(vuln["id"], "MAL-2024-1234");
        assert_eq!(
            vuln["properties"],
            serde_json::json!([{ "name": "uv-sbom:advisory-type", "value": "malicious" }])
        );
    }

    #[test]
    fn test_format_malicious_advisory_type_precedes_resolution_guide_properties() {
        use crate::application::read_models::{
            IntroducedByView, ResolutionEntryView, ResolutionGuideView,
        };

        let mut model = create_test_read_model();
        model.vulnerabilities = Some(report_with(vec![malicious_vulnerability()]));
        model.resolution_guide = Some(ResolutionGuideView {
            entries: vec![ResolutionEntryView {
                vulnerable_package: "evil-pkg".to_string(),
                current_version: "1.0.0".to_string(),
                fixed_version: None,
                version_jump: None,
                severity: SeverityView::None,
                vulnerability_id: "MAL-2024-1234".to_string(),
                introduced_by: vec![IntroducedByView {
                    package_name: "my-app".to_string(),
                    version: "1.0.0".to_string(),
                }],
                dependency_chains: vec![],
                epss_percentile: None,
                in_kev: None,
            }],
        });

        let json = CycloneDxFormatter::new().format(&model).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();

        let props = parsed["vulnerabilities"][0]["properties"]
            .as_array()
            .unwrap();
        assert_eq!(props.len(), 2);
        assert_eq!(props[0]["name"], "uv-sbom:advisory-type");
        assert_eq!(props[0]["value"], "malicious");
        assert_eq!(props[1]["name"], "uv-sbom:introduced-by");
        assert_eq!(props[1]["value"], "my-app@1.0.0");
    }

    #[test]
    fn test_format_vulnerability_without_details_has_unknown_severity() {
        let mut model = create_test_read_model();
        let mut unevaluated = malicious_vulnerability();
        unevaluated.id = "CVE-2024-9999".to_string();
        unevaluated.is_malicious = false;
        unevaluated.severity = SeverityView::Unknown;
        model.vulnerabilities = Some(report_with(vec![unevaluated]));

        let json = CycloneDxFormatter::new().format(&model).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();

        assert_eq!(
            parsed["vulnerabilities"][0]["ratings"][0]["severity"],
            "unknown"
        );
    }

    #[test]
    fn test_format_non_malicious_vulnerability_has_no_advisory_type_property() {
        let mut model = create_test_read_model();
        let mut regular = malicious_vulnerability();
        regular.id = "CVE-2024-9999".to_string();
        regular.is_malicious = false;
        model.vulnerabilities = Some(report_with(vec![malicious_vulnerability(), regular]));

        let json = CycloneDxFormatter::new().format(&model).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();

        let regular_entry = &parsed["vulnerabilities"][1];
        assert_eq!(regular_entry["id"], "CVE-2024-9999");
        // No guide and not malicious: the properties field is omitted entirely.
        assert!(regular_entry.get("properties").is_none());
        assert_eq!(json.matches("\"uv-sbom:advisory-type\"").count(), 1);
    }

    // ============================================================
    // Official CycloneDX 1.7 schema validation (#1420)
    // ============================================================

    /// The official CycloneDX 1.7 JSON schema and the schemas it references,
    /// vendored so the tests need no network. Source and version:
    /// `tests/fixtures/bom-1.7.schema.json.md`.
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

    /// Serves the vendored schemas that `bom-1.7.schema.json` references by
    /// relative `$ref`, so validation never touches the network.
    struct VendoredSchemaRetriever;

    impl jsonschema::Retrieve for VendoredSchemaRetriever {
        fn retrieve(
            &self,
            uri: &jsonschema::Uri<String>,
        ) -> std::result::Result<serde_json::Value, Box<dyn std::error::Error + Send + Sync>>
        {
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

    /// Fails with every schema violation if `bom` does not conform to the
    /// official CycloneDX 1.7 schema.
    fn assert_conforms_to_cyclonedx_schema(bom: &serde_json::Value) {
        let schema: serde_json::Value = serde_json::from_str(CYCLONEDX_SCHEMA).unwrap();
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
            "CycloneDX output violates the 1.7 schema:\n{}",
            errors.join("\n")
        );
    }

    #[test]
    fn test_output_with_vulnerabilities_conforms_to_cyclonedx_schema() {
        let mut model = create_test_read_model();
        // A schema-valid serial number (the shared fixture uses a stub).
        model.metadata.serial_number = "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79".to_string();
        let severities = [
            SeverityView::Critical,
            SeverityView::High,
            SeverityView::Medium,
            SeverityView::Low,
            SeverityView::None,
            SeverityView::Unknown,
        ];
        let vulnerabilities = severities
            .iter()
            .enumerate()
            .map(|(i, severity)| {
                let mut vuln = malicious_vulnerability();
                vuln.bom_ref = format!("vuln-{i}");
                vuln.id = format!("CVE-2024-{i:04}");
                vuln.is_malicious = false;
                vuln.severity = *severity;
                vuln.cvss_score = Some(7.5);
                vuln
            })
            .collect();
        model.vulnerabilities = Some(report_with(vulnerabilities));

        let json = CycloneDxFormatter::new().format(&model).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();

        // Every rating severity is a lowercase CycloneDX enum member (#1420).
        let emitted: Vec<&str> = parsed["vulnerabilities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["ratings"][0]["severity"].as_str().unwrap())
            .collect();
        assert_eq!(
            emitted,
            ["critical", "high", "medium", "low", "none", "unknown"]
        );
        assert_conforms_to_cyclonedx_schema(&parsed);
    }

    #[test]
    fn test_output_without_vulnerabilities_conforms_to_cyclonedx_schema() {
        let mut model = create_test_read_model();
        model.metadata.serial_number = "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79".to_string();

        let json = CycloneDxFormatter::new().format(&model).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();

        assert_conforms_to_cyclonedx_schema(&parsed);
    }
}
