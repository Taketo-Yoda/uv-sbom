//! Minimum-elements validation use case.
//!
//! A pure function that inspects an already-built `SbomReadModel` against
//! a `MinimumElementsProfile` and produces a `MinimumElementsReport`.

use crate::application::read_models::component_view::ComponentView;
use crate::application::read_models::sbom_read_model::SbomReadModel;
use crate::application::read_models::{
    FieldStatus, MinimumElementsFieldEntry, MinimumElementsReport,
};
use crate::sbom_generation::domain::minimum_elements_profile::MinimumElementsProfile;

/// Validates the SBOM read model against the given profile and returns a report.
pub fn check_minimum_elements(
    model: &SbomReadModel,
    profile: MinimumElementsProfile,
) -> MinimumElementsReport {
    let entries = profile
        .required_fields()
        .iter()
        .map(|field| MinimumElementsFieldEntry {
            field_id: field.id,
            label: field.label,
            status: evaluate_field(model, field.id),
        })
        .collect();

    MinimumElementsReport { profile, entries }
}

fn evaluate_field(model: &SbomReadModel, field_id: &str) -> FieldStatus {
    match field_id {
        "supplier_name" => {
            // uv-sbom does not currently have a supplier data source distinct
            // from the project name; report Missing to avoid overstating
            // compliance.
            FieldStatus::Missing
        }
        "component_name" => check_per_component(model, |c| !c.name.is_empty()),
        "component_version" => check_per_component(model, |c| !c.version.is_empty()),
        "unique_identifier" => check_per_component(model, |c| !c.purl.is_empty()),
        "dependency_relationship" => {
            if model.dependencies.is_some() {
                FieldStatus::Present
            } else {
                FieldStatus::Missing
            }
        }
        "author_name" => {
            // tool_name identifies the generating tool, not the human/org
            // author of the SBOM data; report Missing to avoid overstating
            // compliance.
            FieldStatus::Missing
        }
        "timestamp" => {
            if model.metadata.timestamp.is_empty() {
                FieldStatus::Missing
            } else {
                FieldStatus::Present
            }
        }
        "component_hash" => check_per_component(model, |c| c.sha256_hash.is_some()),
        "license" => check_per_component(model, |c| c.license.is_some()),
        _ => FieldStatus::Missing,
    }
}

/// For per-component optional fields: Present if all have it, Partial if some, Missing if none.
fn check_per_component(
    model: &SbomReadModel,
    predicate: impl Fn(&ComponentView) -> bool,
) -> FieldStatus {
    if model.components.is_empty() {
        return FieldStatus::Missing;
    }
    let count = model.components.iter().filter(|c| predicate(c)).count();
    if count == model.components.len() {
        FieldStatus::Present
    } else if count > 0 {
        FieldStatus::Partial
    } else {
        FieldStatus::Missing
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::read_models::component_view::{ComponentView, LicenseView};
    use crate::application::read_models::sbom_read_model::{
        GenerationContext, MetadataComponentView, SbomMetadataView, SbomReadModel,
    };

    fn base_metadata() -> SbomMetadataView {
        SbomMetadataView {
            timestamp: "2026-01-01T00:00:00Z".to_string(),
            tool_name: "uv-sbom".to_string(),
            tool_version: "1.0.0".to_string(),
            serial_number: "urn:uuid:test".to_string(),
            component: Some(MetadataComponentView {
                name: "test-project".to_string(),
                version: "0.1.0".to_string(),
            }),
            generation_context: GenerationContext::default(),
        }
    }

    fn make_component(name: &str, hash: Option<&str>, license: Option<&str>) -> ComponentView {
        ComponentView {
            bom_ref: format!("pkg:{name}"),
            name: name.to_string(),
            version: "1.0.0".to_string(),
            purl: format!("pkg:pypi/{name}@1.0.0"),
            license: license.map(|l| LicenseView {
                spdx_id: Some(l.to_string()),
                name: l.to_string(),
            }),
            description: None,
            sha256_hash: hash.map(|h| h.to_string()),
            is_direct_dependency: true,
        }
    }

    fn full_model() -> SbomReadModel {
        use crate::application::read_models::dependency_view::DependencyView;

        SbomReadModel {
            metadata: base_metadata(),
            components: vec![
                make_component("requests", Some("abc123"), Some("Apache-2.0")),
                make_component("flask", Some("def456"), Some("BSD-3-Clause")),
            ],
            dependencies: Some(DependencyView {
                direct: vec!["pkg:requests".to_string(), "pkg:flask".to_string()],
                transitive: std::collections::HashMap::new(),
            }),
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
    fn test_cisa2026_full_data_unsupported_fields_missing() {
        let model = full_model();
        let report = check_minimum_elements(&model, MinimumElementsProfile::Cisa2026);
        assert_eq!(report.entries.len(), 7);
        // supplier_name and author_name have no real data source → Missing
        let supplier = report
            .entries
            .iter()
            .find(|e| e.field_id == "supplier_name")
            .unwrap();
        assert_eq!(supplier.status, FieldStatus::Missing);
        let author = report
            .entries
            .iter()
            .find(|e| e.field_id == "author_name")
            .unwrap();
        assert_eq!(author.status, FieldStatus::Missing);
        // All other fields should be Present
        for entry in &report.entries {
            if entry.field_id != "supplier_name" && entry.field_id != "author_name" {
                assert_eq!(
                    entry.status,
                    FieldStatus::Present,
                    "{} should be Present",
                    entry.field_id
                );
            }
        }
    }

    #[test]
    fn test_bsi_full_data_unsupported_fields_missing() {
        let model = full_model();
        let report = check_minimum_elements(&model, MinimumElementsProfile::Bsi);
        assert_eq!(report.entries.len(), 9);
        assert_eq!(report.missing_count(), 2); // supplier_name, author_name
    }

    #[test]
    fn test_cra_full_data_unsupported_fields_missing() {
        let model = full_model();
        let report = check_minimum_elements(&model, MinimumElementsProfile::Cra);
        assert_eq!(report.entries.len(), 8);
        assert_eq!(report.missing_count(), 2); // supplier_name, author_name
    }

    #[test]
    fn test_partial_hashes() {
        let mut model = full_model();
        model.components = vec![
            make_component("requests", Some("abc123"), Some("Apache-2.0")),
            make_component("flask", None, Some("BSD-3-Clause")),
        ];
        let report = check_minimum_elements(&model, MinimumElementsProfile::Bsi);
        let hash_entry = report
            .entries
            .iter()
            .find(|e| e.field_id == "component_hash")
            .unwrap();
        assert_eq!(hash_entry.status, FieldStatus::Partial);
    }

    #[test]
    fn test_partial_licenses() {
        let mut model = full_model();
        model.components = vec![
            make_component("requests", Some("abc123"), Some("Apache-2.0")),
            make_component("flask", Some("def456"), None),
        ];
        let report = check_minimum_elements(&model, MinimumElementsProfile::Bsi);
        let license_entry = report
            .entries
            .iter()
            .find(|e| e.field_id == "license")
            .unwrap();
        assert_eq!(license_entry.status, FieldStatus::Partial);
    }

    #[test]
    fn test_no_hashes_missing() {
        let mut model = full_model();
        model.components = vec![
            make_component("requests", None, Some("Apache-2.0")),
            make_component("flask", None, Some("BSD-3-Clause")),
        ];
        let report = check_minimum_elements(&model, MinimumElementsProfile::Cra);
        let hash_entry = report
            .entries
            .iter()
            .find(|e| e.field_id == "component_hash")
            .unwrap();
        assert_eq!(hash_entry.status, FieldStatus::Missing);
    }

    #[test]
    fn test_supplier_name_always_missing() {
        // supplier_name has no real data source; always Missing regardless of model state
        let model = full_model();
        let report = check_minimum_elements(&model, MinimumElementsProfile::Cisa2026);
        let entry = report
            .entries
            .iter()
            .find(|e| e.field_id == "supplier_name")
            .unwrap();
        assert_eq!(entry.status, FieldStatus::Missing);
    }

    #[test]
    fn test_no_dependencies_missing() {
        let mut model = full_model();
        model.dependencies = None;
        let report = check_minimum_elements(&model, MinimumElementsProfile::Cisa2026);
        let entry = report
            .entries
            .iter()
            .find(|e| e.field_id == "dependency_relationship")
            .unwrap();
        assert_eq!(entry.status, FieldStatus::Missing);
    }

    #[test]
    fn test_empty_components_all_component_fields_missing() {
        let mut model = full_model();
        model.components = vec![];
        let report = check_minimum_elements(&model, MinimumElementsProfile::Bsi);

        for field_id in [
            "component_name",
            "component_version",
            "unique_identifier",
            "component_hash",
            "license",
        ] {
            let entry = report
                .entries
                .iter()
                .find(|e| e.field_id == field_id)
                .unwrap();
            assert_eq!(
                entry.status,
                FieldStatus::Missing,
                "{field_id} should be Missing when components is empty"
            );
        }
    }

    #[test]
    fn test_partial_component_version() {
        let mut model = full_model();
        let mut comp_empty_ver = make_component("empty-ver", Some("abc"), Some("MIT"));
        comp_empty_ver.version = String::new();
        model.components = vec![
            make_component("requests", Some("abc123"), Some("Apache-2.0")),
            comp_empty_ver,
        ];
        let report = check_minimum_elements(&model, MinimumElementsProfile::Cisa2026);
        let entry = report
            .entries
            .iter()
            .find(|e| e.field_id == "component_version")
            .unwrap();
        assert_eq!(entry.status, FieldStatus::Partial);
    }

    #[test]
    fn test_partial_component_purl() {
        let mut model = full_model();
        let mut comp_empty_purl = make_component("no-purl", Some("abc"), Some("MIT"));
        comp_empty_purl.purl = String::new();
        model.components = vec![
            make_component("requests", Some("abc123"), Some("Apache-2.0")),
            comp_empty_purl,
        ];
        let report = check_minimum_elements(&model, MinimumElementsProfile::Cisa2026);
        let entry = report
            .entries
            .iter()
            .find(|e| e.field_id == "unique_identifier")
            .unwrap();
        assert_eq!(entry.status, FieldStatus::Partial);
    }

    #[test]
    fn test_unknown_field_id_returns_missing() {
        let model = full_model();
        assert_eq!(
            evaluate_field(&model, "unknown_field"),
            FieldStatus::Missing
        );
    }

    #[test]
    fn test_report_preserves_profile() {
        let model = full_model();
        let report = check_minimum_elements(&model, MinimumElementsProfile::Bsi);
        assert_eq!(report.profile, MinimumElementsProfile::Bsi);
    }

    #[test]
    fn test_report_entries_order_matches_profile() {
        let model = full_model();
        let report = check_minimum_elements(&model, MinimumElementsProfile::Cisa2026);
        let profile_ids: Vec<&str> = MinimumElementsProfile::Cisa2026
            .required_fields()
            .iter()
            .map(|f| f.id)
            .collect();
        let report_ids: Vec<&str> = report.entries.iter().map(|e| e.field_id).collect();
        assert_eq!(report_ids, profile_ids);
    }
}
