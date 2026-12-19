use super::GenerateSbomUseCase;
use crate::application::dto::{CheckResults, SbomResponse};
use crate::ports::outbound::{
    ExploitabilityRepository, LicenseRepository, LockfileReader, MaintenanceRepository,
    ProgressReporter, ProjectConfigReader, PythonCompatibilityRepository, ReleaseRepository,
    VulnerabilityRepository, YankedStatusRepository,
};
use crate::sbom_generation::domain::{
    DependencyGraph, EnrichedPackage, UpgradeRecommendation, UvLockSimulator,
};
use crate::sbom_generation::services::SbomGenerator;
use crate::shared::Result;

impl<LR, PCR, LREPO, PR, VREPO, MREPO, PCREPO, USIM, EREPO, YREPO, RREPO>
    GenerateSbomUseCase<LR, PCR, LREPO, PR, VREPO, MREPO, PCREPO, USIM, EREPO, YREPO, RREPO>
where
    LR: LockfileReader,
    PCR: ProjectConfigReader,
    LREPO: LicenseRepository + Clone,
    PR: ProgressReporter,
    VREPO: VulnerabilityRepository + Clone,
    MREPO: MaintenanceRepository + Clone,
    PCREPO: PythonCompatibilityRepository + Clone,
    USIM: UvLockSimulator,
    EREPO: ExploitabilityRepository,
    YREPO: YankedStatusRepository + Clone,
    RREPO: ReleaseRepository + Clone,
{
    /// Builds a response for dry-run mode (validation only)
    pub(super) fn build_dry_run_response(&self) -> Result<SbomResponse> {
        self.required
            .progress_reporter
            .report_completion("Success: Configuration validated. No issues found.");
        let metadata = SbomGenerator::generate_default_metadata();
        Ok(SbomResponse::builder()
            .metadata(metadata)
            .build()
            .expect("dry-run response build should not fail"))
    }

    /// Builds the final SBOM response
    pub(super) fn build_response(
        &self,
        enriched_packages: Vec<EnrichedPackage>,
        dependency_graph: Option<DependencyGraph>,
        upgrade_recommendations: Option<Vec<UpgradeRecommendation>>,
        check_results: CheckResults,
        exclude_groups: Vec<String>,
    ) -> SbomResponse {
        let metadata = SbomGenerator::generate_default_metadata();

        let has_vulnerabilities_above_threshold = check_results
            .vulnerability_check_result
            .as_ref()
            .map(|result| result.threshold_exceeded)
            .unwrap_or(false);

        let has_license_violations = check_results
            .license_compliance_result
            .as_ref()
            .map(|result| result.has_violations())
            .unwrap_or(false);

        let mut builder = SbomResponse::builder()
            .enriched_packages(enriched_packages)
            .metadata(metadata)
            .has_vulnerabilities_above_threshold(has_vulnerabilities_above_threshold)
            .has_license_violations(has_license_violations)
            .baseline_suppressed_count(check_results.baseline_suppressed_count)
            .applied_group_filter(exclude_groups);

        if let Some(graph) = dependency_graph {
            builder = builder.dependency_graph(graph);
        }
        if let Some(result) = check_results.vulnerability_check_result {
            builder = builder.vulnerability_check_result(result);
        }
        if let Some(result) = check_results.license_compliance_result {
            builder = builder.license_compliance_result(result);
        }
        if let Some(recommendations) = upgrade_recommendations {
            builder = builder.upgrade_recommendations(recommendations);
        }
        if let Some(report) = check_results.abandoned_packages_report {
            builder = builder.abandoned_packages_report(report);
        }
        if let Some(report) = check_results.non_pypi_packages_report {
            builder = builder.non_pypi_packages_report(report);
        }
        if let Some(report) = check_results.python_compatibility_report {
            builder = builder.python_compatibility_report(report);
        }
        if let Some(report) = check_results.yanked_packages_report {
            builder = builder.yanked_packages_report(report);
        }
        if let Some(report) = check_results.fresh_release_report {
            builder = builder.fresh_release_report(report);
        }
        if let Some(view) = check_results.explain_view {
            builder = builder.explain_view(view);
        }
        if let Some(tree) = check_results.dependency_tree {
            builder = builder.dependency_tree(tree);
        }

        builder.build().expect("response build should not fail")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::use_cases::generate_sbom::tests::test_helpers::*;

    mod tests_response {
        use super::*;
        use crate::sbom_generation::domain::services::VulnerabilityCheckResult;

        #[test]
        fn test_build_response() {
            let use_case = UseCaseBuilder::default().build();
            let enriched_packages = vec![EnrichedPackage::new(
                pkg("test-pkg", "1.0.0"),
                Some("MIT".to_string()),
                Some("Test description".to_string()),
            )];

            let response = use_case.build_response(
                enriched_packages,
                None,
                None,
                CheckResults::default(),
                vec![],
            );

            assert_eq!(response.enriched_packages.len(), 1);
            assert!(response.dependency_graph.is_none());
            assert!(response.vulnerability_check_result.is_none());
            assert!(!response.metadata.serial_number().is_empty());
            assert!(!response.metadata.timestamp().is_empty());
            assert!(response.explain_view.is_none());
            assert!(response.dependency_tree.is_none());
        }

        #[test]
        fn test_build_response_with_threshold_exceeded() {
            use crate::sbom_generation::domain::vulnerability::{
                CvssScore, Severity, Vulnerability,
            };

            let use_case = UseCaseBuilder::default().build();
            let enriched_packages = vec![EnrichedPackage::new(
                pkg("test-pkg", "1.0.0"),
                Some("MIT".to_string()),
                Some("Test description".to_string()),
            )];
            let vuln = Vulnerability::new(
                "CVE-2024-001".to_string(),
                Some(CvssScore::new(9.0).unwrap()),
                Severity::Critical,
                None,
                None,
                vec![],
            )
            .unwrap();
            let pkg_vulns = crate::sbom_generation::domain::PackageVulnerabilities::new(
                "test-pkg".to_string(),
                "1.0.0".to_string(),
                vec![vuln],
            );
            let check_result = VulnerabilityCheckResult {
                above_threshold: vec![pkg_vulns],
                below_threshold: vec![],
                threshold_exceeded: true,
                ..Default::default()
            };

            let response = use_case.build_response(
                enriched_packages,
                None,
                None,
                CheckResults {
                    vulnerability_check_result: Some(check_result),
                    ..Default::default()
                },
                vec![],
            );

            assert!(response.has_vulnerabilities_above_threshold);
            assert!(
                response
                    .vulnerability_check_result
                    .unwrap()
                    .threshold_exceeded
            );
        }

        #[test]
        fn test_build_response_with_threshold_not_exceeded() {
            use crate::sbom_generation::domain::vulnerability::{
                CvssScore, Severity, Vulnerability,
            };

            let use_case = UseCaseBuilder::default().build();
            let enriched_packages = vec![EnrichedPackage::new(
                pkg("test-pkg", "1.0.0"),
                Some("MIT".to_string()),
                Some("Test description".to_string()),
            )];
            let vuln = Vulnerability::new(
                "CVE-2024-001".to_string(),
                Some(CvssScore::new(3.0).unwrap()),
                Severity::Low,
                None,
                None,
                vec![],
            )
            .unwrap();
            let pkg_vulns = crate::sbom_generation::domain::PackageVulnerabilities::new(
                "test-pkg".to_string(),
                "1.0.0".to_string(),
                vec![vuln],
            );
            let check_result = VulnerabilityCheckResult {
                above_threshold: vec![],
                below_threshold: vec![pkg_vulns],
                threshold_exceeded: false,
                ..Default::default()
            };

            let response = use_case.build_response(
                enriched_packages,
                None,
                None,
                CheckResults {
                    vulnerability_check_result: Some(check_result),
                    ..Default::default()
                },
                vec![],
            );

            assert!(!response.has_vulnerabilities_above_threshold);
            assert!(
                !response
                    .vulnerability_check_result
                    .unwrap()
                    .threshold_exceeded
            );
        }
    }
}
