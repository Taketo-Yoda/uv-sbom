use super::super::upgrade_recommendation_view::{
    ConstraintOutcomeView, ConstraintSuggestionView, UpgradeEntryView, UpgradeRecommendationView,
};
use crate::application::read_models::VersionJumpView;
use crate::sbom_generation::domain::services::version_jump_classifier;
use crate::sbom_generation::domain::services::VulnerabilityCheckResult;
use crate::sbom_generation::domain::upgrade_recommendation::{
    ConstraintOutcome, ConstraintSuggestion,
};
use crate::sbom_generation::domain::UpgradeRecommendation;
use std::collections::HashMap;

fn map_constraint_suggestion(cs: &ConstraintSuggestion) -> ConstraintSuggestionView {
    ConstraintSuggestionView {
        package_name: cs.package_name.clone(),
        min_version: cs.min_version.clone(),
        outcome: match &cs.outcome {
            ConstraintOutcome::Verified { resolved_version } => ConstraintOutcomeView::Verified {
                resolved_version: resolved_version.clone(),
            },
            ConstraintOutcome::DoesNotResolve { reason } => ConstraintOutcomeView::DoesNotResolve {
                reason: reason.clone(),
            },
            ConstraintOutcome::SimulationFailed { error } => {
                ConstraintOutcomeView::SimulationFailed {
                    error: error.clone(),
                }
            }
        },
    }
}

/// Maps a slice of domain UpgradeRecommendation to an UpgradeRecommendationView.
///
/// `vuln_result` provides the current version of transitive packages so the
/// builder can classify the version jump (current → resolved). When `None`,
/// every entry gets `version_jump: None`.
pub(super) fn build_upgrade_recommendations(
    recommendations: &[UpgradeRecommendation],
    vuln_result: Option<&VulnerabilityCheckResult>,
) -> UpgradeRecommendationView {
    let current_versions: HashMap<&str, &str> = vuln_result
        .into_iter()
        .flat_map(|vr| vr.above_threshold.iter().chain(vr.below_threshold.iter()))
        .map(|pv| (pv.package_name(), pv.current_version()))
        .collect();

    let entries = recommendations
        .iter()
        .map(|rec| match rec {
            UpgradeRecommendation::Upgradable {
                direct_dep_name,
                direct_dep_target_version,
                transitive_dep_name,
                transitive_resolved_version,
                vulnerability_id,
                ..
            } => {
                let version_jump = current_versions
                    .get(transitive_dep_name.as_str())
                    .and_then(|current| {
                        version_jump_classifier::classify(current, transitive_resolved_version)
                    })
                    .map(VersionJumpView::from);
                UpgradeEntryView::Upgradable {
                    direct_dep: direct_dep_name.clone(),
                    target_version: direct_dep_target_version.clone(),
                    transitive_dep: transitive_dep_name.clone(),
                    resolved_version: transitive_resolved_version.clone(),
                    vulnerability_id: vulnerability_id.clone(),
                    version_jump,
                }
            }
            UpgradeRecommendation::Unresolvable {
                direct_dep_name,
                transitive_dep_name,
                fixed_version,
                reason,
                vulnerability_id,
                constraint_suggestion,
            } => UpgradeEntryView::Unresolvable {
                direct_dep_name: direct_dep_name.clone(),
                transitive_dep_name: transitive_dep_name.clone(),
                fixed_version: fixed_version.clone(),
                reason: reason.clone(),
                vulnerability_id: vulnerability_id.clone(),
                constraint_suggestion: constraint_suggestion
                    .as_ref()
                    .map(map_constraint_suggestion),
            },
            UpgradeRecommendation::SimulationFailed {
                direct_dep_name,
                error,
            } => UpgradeEntryView::SimulationFailed {
                direct_dep: direct_dep_name.clone(),
                error: error.clone(),
            },
        })
        .collect();

    UpgradeRecommendationView { entries }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::read_models::VersionJumpView;
    use crate::sbom_generation::domain::vulnerability::{
        CvssScore, PackageVulnerabilities, Severity, Vulnerability,
    };

    fn vuln(id: &str) -> Vulnerability {
        Vulnerability::new(
            id.to_string(),
            Some(CvssScore::new(7.5).unwrap()),
            Severity::High,
            None,
            None,
            vec![],
        )
        .unwrap()
    }

    fn vuln_result(entries: Vec<(&str, &str, &str)>) -> VulnerabilityCheckResult {
        let above: Vec<PackageVulnerabilities> = entries
            .into_iter()
            .map(|(name, version, cve)| {
                PackageVulnerabilities::new(name.to_string(), version.to_string(), vec![vuln(cve)])
            })
            .collect();
        VulnerabilityCheckResult {
            above_threshold: above,
            below_threshold: vec![],
            threshold_exceeded: false,
            ignored_cves: vec![],
        }
    }

    #[test]
    fn test_version_jump_classified_for_upgradable() {
        let recs = vec![UpgradeRecommendation::Upgradable {
            direct_dep_name: "httpx".to_string(),
            direct_dep_target_version: "0.28.1".to_string(),
            transitive_dep_name: "h11".to_string(),
            transitive_resolved_version: "0.16.0".to_string(),
            vulnerability_id: "CVE-2024-0001".to_string(),
        }];
        let vr = vuln_result(vec![("h11", "0.14.0", "CVE-2024-0001")]);
        let view = build_upgrade_recommendations(&recs, Some(&vr));

        match &view.entries[0] {
            UpgradeEntryView::Upgradable { version_jump, .. } => {
                assert_eq!(*version_jump, Some(VersionJumpView::Minor));
            }
            _ => panic!("expected Upgradable"),
        }
    }

    #[test]
    fn test_version_jump_none_without_vuln_result() {
        let recs = vec![UpgradeRecommendation::Upgradable {
            direct_dep_name: "httpx".to_string(),
            direct_dep_target_version: "0.28.1".to_string(),
            transitive_dep_name: "h11".to_string(),
            transitive_resolved_version: "0.16.0".to_string(),
            vulnerability_id: "CVE-2024-0001".to_string(),
        }];
        let view = build_upgrade_recommendations(&recs, None);

        match &view.entries[0] {
            UpgradeEntryView::Upgradable { version_jump, .. } => {
                assert_eq!(*version_jump, None);
            }
            _ => panic!("expected Upgradable"),
        }
    }

    #[test]
    fn test_version_jump_none_for_calver() {
        let recs = vec![UpgradeRecommendation::Upgradable {
            direct_dep_name: "pip".to_string(),
            direct_dep_target_version: "24.0".to_string(),
            transitive_dep_name: "certifi".to_string(),
            transitive_resolved_version: "2024.7.22".to_string(),
            vulnerability_id: "CVE-2024-0001".to_string(),
        }];
        let vr = vuln_result(vec![("certifi", "2023.7.22", "CVE-2024-0001")]);
        let view = build_upgrade_recommendations(&recs, Some(&vr));

        match &view.entries[0] {
            UpgradeEntryView::Upgradable { version_jump, .. } => {
                assert_eq!(*version_jump, None);
            }
            _ => panic!("expected Upgradable"),
        }
    }
}
