//! Vulnerability Resolution Guide section.
//!
//! Split by responsibility (#1268): `table` renders the main table (one row per
//! vulnerable transitive package), `chains` renders the "Dependency Chains"
//! subsection.

mod chains;
mod table;

use crate::application::read_models::{ResolutionGuideView, UpgradeRecommendationView};
use crate::i18n::Messages;

/// Renders the vulnerability resolution guide section as a Markdown table.
///
/// When `upgrade_recommendations` is `Some`, an extra "Recommended Action" column is
/// appended to each row, showing whether an upgrade path exists for the affected
/// direct dependency. When `None`, that column is omitted entirely.
pub(in super::super) fn render(
    messages: &'static Messages,
    output: &mut String,
    guide: &ResolutionGuideView,
    upgrade_recommendations: Option<&UpgradeRecommendationView>,
) {
    output.push('\n');
    output.push_str(messages.section_resolution_guide);
    output.push_str("\n\n");
    output.push_str(messages.desc_transitive_vuln_table);
    output.push_str("\n\n");

    table::render(messages, output, guide, upgrade_recommendations);
    chains::render(messages, output, guide);
}

/// Shared fixture for the tests of this module and its sub-modules.
#[cfg(test)]
mod test_support {
    use crate::application::read_models::{
        ComponentView, GenerationContext, LicenseView, SbomMetadataView, SbomReadModel,
    };

    pub(super) fn create_test_read_model() -> SbomReadModel {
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
                    bom_ref: "pkg:pypi/urllib3@1.26.0".to_string(),
                    name: "urllib3".to_string(),
                    version: "1.26.0".to_string(),
                    purl: "pkg:pypi/urllib3@1.26.0".to_string(),
                    license: Some(LicenseView {
                        spdx_id: Some("MIT".to_string()),
                        name: "MIT License".to_string(),
                    }),
                    description: None,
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
}

#[cfg(test)]
mod tests {
    use super::test_support::create_test_read_model;
    use crate::application::ports::SbomFormatter;
    use crate::application::read_models::ResolutionGuideView;
    use crate::i18n::Locale;

    #[test]
    fn test_resolution_guide_omitted_when_empty() {
        let mut model = create_test_read_model();
        model.resolution_guide = Some(ResolutionGuideView { entries: vec![] });

        let formatter = crate::adapters::outbound::formatters::MarkdownFormatter::new(Locale::En);
        let markdown = formatter.format(&model).unwrap();

        assert!(!markdown.contains("## Vulnerability Resolution Guide"));
    }
    #[test]
    fn test_resolution_guide_omitted_when_none() {
        let model = create_test_read_model();
        let formatter = crate::adapters::outbound::formatters::MarkdownFormatter::new(Locale::En);
        let markdown = formatter.format(&model).unwrap();

        assert!(!markdown.contains("## Vulnerability Resolution Guide"));
    }
}
