use super::super::schema::Property;
use crate::application::read_models::{
    LicenseComplianceView, ResolutionGuideView, UpgradeEntryView, UpgradeRecommendationView,
    VulnerabilityView,
};

/// Property name classifying the kind of advisory a vulnerability entry represents.
const ADVISORY_TYPE_PROPERTY: &str = "uv-sbom:advisory-type";

/// Property value marking an OSV malicious-package (`MAL-`) advisory.
const ADVISORY_TYPE_MALICIOUS: &str = "malicious";

/// Build the advisory-type [`Property`] for a vulnerability.
///
/// Returns `Some` only for an OSV malicious-package (`MAL-`) advisory, so consumers
/// can tell malware (remove the package) from an ordinary vulnerability (upgrade it).
/// Regular vulnerabilities get no advisory-type property.
pub(in super::super) fn advisory_type(vuln: &VulnerabilityView) -> Option<Property> {
    vuln.is_malicious.then(|| Property {
        name: ADVISORY_TYPE_PROPERTY.to_string(),
        value: ADVISORY_TYPE_MALICIOUS.to_string(),
    })
}

/// Build vulnerability [`Property`] entries from a resolution guide and upgrade recommendations.
///
/// Returns `None` when no properties are applicable for the given vulnerability.
pub(in super::super) fn from_resolution_guide(
    vuln: &VulnerabilityView,
    resolution_guide: Option<&ResolutionGuideView>,
    upgrade_recommendations: Option<&UpgradeRecommendationView>,
) -> Option<Vec<Property>> {
    let mut properties: Vec<Property> = resolution_guide
        .and_then(|guide| {
            let entry = guide.entries.iter().find(|e| {
                e.vulnerability_id == vuln.id
                    && e.vulnerable_package == vuln.affected_component_name
            });
            entry.map(|e| {
                e.introduced_by
                    .iter()
                    .map(|ib| Property {
                        name: "uv-sbom:introduced-by".to_string(),
                        value: format!("{}@{}", ib.package_name, ib.version),
                    })
                    .collect::<Vec<_>>()
            })
        })
        .unwrap_or_default();

    if let Some(recommendations) = upgrade_recommendations {
        for rec in &recommendations.entries {
            match rec {
                UpgradeEntryView::Upgradable {
                    direct_dep,
                    target_version,
                    transitive_dep,
                    resolved_version,
                    vulnerability_id,
                    ..
                } if vulnerability_id == &vuln.id => {
                    properties.push(Property {
                        name: "uv-sbom:recommended-action".to_string(),
                        value: format!("upgrade {} to {}", direct_dep, target_version),
                    });
                    properties.push(Property {
                        name: "uv-sbom:resolved-version".to_string(),
                        value: format!("{}@{}", transitive_dep, resolved_version),
                    });
                    break;
                }
                UpgradeEntryView::Unresolvable {
                    direct_dep_name,
                    transitive_dep_name,
                    fixed_version,
                    reason,
                    vulnerability_id,
                    constraint_suggestion,
                } if vulnerability_id == &vuln.id => {
                    let _ = (
                        direct_dep_name,
                        transitive_dep_name,
                        fixed_version,
                        constraint_suggestion,
                    );
                    properties.push(Property {
                        name: "uv-sbom:recommended-action".to_string(),
                        value: format!("cannot resolve: {}", reason),
                    });
                    break;
                }
                _ => {}
            }
        }
    }

    if properties.is_empty() {
        None
    } else {
        Some(properties)
    }
}

/// Build BOM-level [`Property`] entries for license compliance information.
pub(in super::super) fn from_license_compliance(
    compliance: &LicenseComplianceView,
) -> Vec<Property> {
    let mut props = Vec::new();

    let status = if compliance.has_violations {
        "FAIL"
    } else {
        "PASS"
    };
    props.push(Property {
        name: "uv-sbom:license-compliance:status".to_string(),
        value: status.to_string(),
    });

    props.push(Property {
        name: "uv-sbom:license-compliance:violation-count".to_string(),
        value: compliance.summary.violation_count.to_string(),
    });

    props.push(Property {
        name: "uv-sbom:license-compliance:warning-count".to_string(),
        value: compliance.summary.warning_count.to_string(),
    });

    for v in &compliance.violations {
        let detail = format!(
            "{}@{}: {} ({})",
            v.package_name, v.package_version, v.license, v.reason,
        );
        props.push(Property {
            name: "uv-sbom:license-compliance:violation".to_string(),
            value: detail,
        });
    }

    props
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::read_models::SeverityView;

    fn vulnerability(is_malicious: bool) -> VulnerabilityView {
        VulnerabilityView {
            bom_ref: "vuln-001".to_string(),
            id: "MAL-2024-1234".to_string(),
            affected_component: "pkg:pypi/evil-pkg@1.0.0".to_string(),
            affected_component_name: "evil-pkg".to_string(),
            affected_version: "1.0.0".to_string(),
            cvss_score: None,
            cvss_vector: None,
            severity: SeverityView::None,
            fixed_version: None,
            description: None,
            source_url: None,
            epss_percentile: None,
            in_kev: None,
            is_malicious,
        }
    }

    #[test]
    fn test_advisory_type_malicious_returns_property() {
        let property = advisory_type(&vulnerability(true)).unwrap();
        assert_eq!(property.name, "uv-sbom:advisory-type");
        assert_eq!(property.value, "malicious");
    }

    #[test]
    fn test_advisory_type_regular_returns_none() {
        assert!(advisory_type(&vulnerability(false)).is_none());
    }
}
