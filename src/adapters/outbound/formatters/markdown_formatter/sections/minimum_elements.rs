use crate::application::read_models::{FieldStatus, MinimumElementsReport};
use crate::i18n::Messages;
use crate::sbom_generation::domain::minimum_elements_profile::MinimumElementsProfile;

const ICON_PRESENT: &str = "✓";
const ICON_PARTIAL: &str = "◐";
const ICON_MISSING: &str = "✗";

/// Renders the "Minimum Elements Check (<profile>)" section into `output`:
/// a description, a count line, and one bullet per entry in `report.entries` order.
pub(in super::super) fn render(
    messages: &'static Messages,
    output: &mut String,
    report: &MinimumElementsReport,
) {
    output.push('\n');
    output.push_str(&Messages::format(
        messages.section_minimum_elements,
        &[profile_name(messages, report.profile)],
    ));
    output.push_str("\n\n");
    output.push_str(messages.desc_minimum_elements);
    output.push_str("\n\n");

    let total = report.entries.len().to_string();
    let partial = report.partial_count().to_string();
    let missing = report.missing_count().to_string();
    output.push_str(&Messages::format(
        messages.label_minimum_elements_summary,
        &[&total, &partial, &missing],
    ));
    output.push_str("\n\n");

    for entry in &report.entries {
        let (name, description) = match field_text(messages, entry.field_id) {
            Some((name, description)) => (name, Some(description)),
            None => (entry.label, None),
        };
        let (icon, suffix) = match entry.status {
            FieldStatus::Present => (ICON_PRESENT, None),
            FieldStatus::Partial => (ICON_PARTIAL, Some(messages.label_minimum_elements_partial)),
            FieldStatus::Missing => (ICON_MISSING, None),
        };
        output.push_str(&format!("- {icon} **{name}**"));
        if let Some(suffix) = suffix {
            output.push(' ');
            output.push_str(suffix);
        }
        if let Some(description) = description {
            output.push_str(": ");
            output.push_str(description);
        }
        output.push('\n');
    }
}

fn profile_name(messages: &'static Messages, profile: MinimumElementsProfile) -> &'static str {
    match profile {
        MinimumElementsProfile::Cisa2026 => messages.label_profile_cisa2026,
        MinimumElementsProfile::Bsi => messages.label_profile_bsi,
        MinimumElementsProfile::Cra => messages.label_profile_cra,
    }
}

/// Returns the localized (name, description) for a required field id, or
/// `None` for an id this formatter does not know.
fn field_text(messages: &'static Messages, field_id: &str) -> Option<(&'static str, &'static str)> {
    let text = match field_id {
        "supplier_name" => (
            messages.min_elem_field_supplier_name,
            messages.min_elem_desc_supplier_name,
        ),
        "component_name" => (
            messages.min_elem_field_component_name,
            messages.min_elem_desc_component_name,
        ),
        "component_version" => (
            messages.min_elem_field_component_version,
            messages.min_elem_desc_component_version,
        ),
        "unique_identifier" => (
            messages.min_elem_field_unique_identifier,
            messages.min_elem_desc_unique_identifier,
        ),
        "dependency_relationship" => (
            messages.min_elem_field_dependency_relationship,
            messages.min_elem_desc_dependency_relationship,
        ),
        "author_name" => (
            messages.min_elem_field_author_name,
            messages.min_elem_desc_author_name,
        ),
        "timestamp" => (
            messages.min_elem_field_timestamp,
            messages.min_elem_desc_timestamp,
        ),
        "component_hash" => (
            messages.min_elem_field_component_hash,
            messages.min_elem_desc_component_hash,
        ),
        "license" => (
            messages.min_elem_field_license,
            messages.min_elem_desc_license,
        ),
        _ => return None,
    };
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::read_models::MinimumElementsFieldEntry;
    use crate::i18n::Locale;

    fn report_with(
        profile: MinimumElementsProfile,
        status_of: impl Fn(&str) -> FieldStatus,
    ) -> MinimumElementsReport {
        MinimumElementsReport {
            profile,
            entries: profile
                .required_fields()
                .iter()
                .map(|f| MinimumElementsFieldEntry {
                    field_id: f.id,
                    label: f.label,
                    status: status_of(f.id),
                })
                .collect(),
        }
    }

    fn all_present(profile: MinimumElementsProfile) -> MinimumElementsReport {
        report_with(profile, |_| FieldStatus::Present)
    }

    fn render_en(report: &MinimumElementsReport) -> String {
        let mut output = String::new();
        render(Messages::for_locale(Locale::En), &mut output, report);
        output
    }

    fn render_ja(report: &MinimumElementsReport) -> String {
        let mut output = String::new();
        render(Messages::for_locale(Locale::Ja), &mut output, report);
        output
    }

    fn bullet_count(output: &str) -> usize {
        output.lines().filter(|l| l.starts_with("- ")).count()
    }

    #[test]
    fn test_cisa2026_heading_and_fields_en() {
        let output = render_en(&all_present(MinimumElementsProfile::Cisa2026));
        assert!(output.contains("## Minimum Elements Check (CISA 2026)"));
        assert_eq!(bullet_count(&output), 7);
        assert!(output.contains("- ✓ **Component Name**: name of each component"));
        assert!(output.contains("- ✓ **Timestamp**: time the SBOM was generated"));
        assert!(!output.contains("Component Hash"));
        assert!(!output.contains("License Information"));
    }

    #[test]
    fn test_bsi_heading_and_fields_en() {
        let output = render_en(&all_present(MinimumElementsProfile::Bsi));
        assert!(output.contains("## Minimum Elements Check (BSI TR-03183-2)"));
        assert_eq!(bullet_count(&output), 9);
        assert!(output.contains("- ✓ **Component Hash**: SHA-256 hash of each component"));
        assert!(output.contains("- ✓ **License Information**: license of each component"));
    }

    #[test]
    fn test_cra_heading_and_fields_en() {
        let output = render_en(&all_present(MinimumElementsProfile::Cra));
        assert!(output.contains("## Minimum Elements Check (EU CRA)"));
        assert_eq!(bullet_count(&output), 8);
        assert!(output.contains("**Component Hash**"));
        assert!(!output.contains("License Information"));
    }

    #[test]
    fn test_status_indicators_en() {
        let report = report_with(MinimumElementsProfile::Bsi, |id| match id {
            "component_hash" => FieldStatus::Partial,
            "dependency_relationship" => FieldStatus::Missing,
            _ => FieldStatus::Present,
        });
        let output = render_en(&report);
        assert!(output.contains(
            "- ◐ **Component Hash** (partial: not all components): SHA-256 hash of each component"
        ));
        assert!(
            output.contains("- ✗ **Dependency Relationship**: dependency graph between components")
        );
        assert!(output.contains("- ✓ **License Information**"));
        assert!(output.contains("9 fields checked: 1 partial, 1 missing."));
    }

    #[test]
    fn test_unsupported_fields_missing_descriptions_en() {
        let report = report_with(MinimumElementsProfile::Cisa2026, |id| match id {
            "supplier_name" | "author_name" => FieldStatus::Missing,
            "component_version" => FieldStatus::Partial,
            _ => FieldStatus::Present,
        });
        let output = render_en(&report);
        assert!(output.contains(
            "- ✗ **Supplier Name**: supplier of each component; uv-sbom does not collect supplier information, so this is always reported as missing"
        ));
        assert!(output.contains(
            "- ✗ **Author of SBOM Data**: person or organization that authored the SBOM data; uv-sbom records only the generating tool, so this is always reported as missing"
        ));
        assert!(output.contains(
            "- ◐ **Component Version** (partial: not all components): version of each component"
        ));
        assert!(output.contains("7 fields checked: 1 partial, 2 missing."));
    }

    #[test]
    fn test_all_present_summary_line_en() {
        let output = render_en(&all_present(MinimumElementsProfile::Cisa2026));
        assert!(output.contains("7 fields checked: 0 partial, 0 missing."));
        assert!(output
            .lines()
            .filter(|l| l.starts_with("- "))
            .all(|l| l.starts_with(&format!("- {ICON_PRESENT} "))));
    }

    #[test]
    fn test_heading_and_fields_ja() {
        let report = report_with(MinimumElementsProfile::Bsi, |id| match id {
            "license" => FieldStatus::Partial,
            _ => FieldStatus::Present,
        });
        let output = render_ja(&report);
        assert!(output.contains("## 最小要素チェック (BSI TR-03183-2)"));
        assert!(output.contains("- ✓ **サプライヤー名**"));
        assert!(
            output.contains("- ◐ **ライセンス情報** （一部のみ：全コンポーネントではありません）")
        );
        assert!(output.contains("9 項目を確認：一部のみ 1 件、なし 0 件。"));
    }

    #[test]
    fn test_unknown_field_falls_back_to_domain_label() {
        let report = MinimumElementsReport {
            profile: MinimumElementsProfile::Cisa2026,
            entries: vec![MinimumElementsFieldEntry {
                field_id: "unknown_field",
                label: "Unknown Field",
                status: FieldStatus::Missing,
            }],
        };
        let output = render_en(&report);
        assert!(output.contains("- ✗ **Unknown Field**\n"));
    }

    #[test]
    fn test_every_profile_field_has_localized_text() {
        for locale in [Locale::En, Locale::Ja] {
            let messages = Messages::for_locale(locale);
            for profile in [
                MinimumElementsProfile::Cisa2026,
                MinimumElementsProfile::Bsi,
                MinimumElementsProfile::Cra,
            ] {
                for field in profile.required_fields() {
                    assert!(
                        field_text(messages, field.id).is_some(),
                        "no localized text for field id {}",
                        field.id
                    );
                }
            }
        }
    }
}
