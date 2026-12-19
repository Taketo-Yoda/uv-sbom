use crate::application::read_models::abandoned_package::AbandonedPackagesReport;
use crate::application::read_models::dependency_tree_view::DependencyTreeView;
use crate::application::read_models::explain_view::ExplainView;
use crate::application::read_models::fresh_release::FreshReleaseReport;
use crate::application::read_models::non_pypi_package::NonPyPiPackagesReport;
use crate::application::read_models::python_compatibility::PythonCompatibilityReport;
use crate::application::read_models::yanked_package::YankedPackagesReport;
use crate::sbom_generation::domain::license_policy::LicenseComplianceResult;
use crate::sbom_generation::domain::services::VulnerabilityCheckResult;
use crate::sbom_generation::domain::{
    DependencyGraph, EnrichedPackage, SbomMetadata, UpgradeRecommendation,
};
use crate::shared::error::SbomError;

/// SbomResponse - Internal response DTO from SBOM generation use case
///
/// This DTO contains the rich data structures produced by the use case,
/// which adapters can then format into the appropriate output format.
#[derive(Debug, Clone)]
pub struct SbomResponse {
    /// Packages enriched with license information
    pub enriched_packages: Vec<EnrichedPackage>,
    /// Optional dependency graph (only present when requested)
    pub dependency_graph: Option<DependencyGraph>,
    /// SBOM metadata (timestamp, tool info, serial number)
    pub metadata: SbomMetadata,
    /// Whether vulnerabilities above threshold were detected
    /// Used to determine exit code for CI integration
    pub has_vulnerabilities_above_threshold: bool,
    /// Optional vulnerability check result with threshold evaluation
    /// Contains above/below threshold separation for formatting
    pub vulnerability_check_result: Option<VulnerabilityCheckResult>,
    /// Optional license compliance result (only present when license check is enabled)
    pub license_compliance_result: Option<LicenseComplianceResult>,
    /// Whether license violations were detected
    pub has_license_violations: bool,
    /// Upgrade recommendations for vulnerable transitive dependencies.
    /// Populated only when `suggest_fix` was true in the request.
    pub upgrade_recommendations: Option<Vec<UpgradeRecommendation>>,
    /// Abandoned packages report.
    /// Populated only when `check_abandoned` was true in the request.
    pub abandoned_packages_report: Option<AbandonedPackagesReport>,
    /// Non-PyPI packages report.
    /// Populated only when `check_non_pypi` was true in the request.
    pub non_pypi_packages_report: Option<NonPyPiPackagesReport>,
    /// Python version compatibility report.
    /// Populated only when `target_python` was set in the request.
    pub python_compatibility_report: Option<PythonCompatibilityReport>,
    /// Yanked packages report.
    /// Populated only when `check_yanked` was true in the request.
    pub yanked_packages_report: Option<YankedPackagesReport>,
    /// Fresh release report.
    /// Populated only when `check_fresh_releases` was true in the request.
    pub fresh_release_report: Option<FreshReleaseReport>,
    /// Dependency path trace for `--explain`.
    /// Populated only when `explain_package` was set in the request AND a
    /// dependency graph was built (`include_dependency_info` was true).
    pub explain_view: Option<ExplainView>,
    /// Dependency tree visualization for `--show-dependency-tree`.
    /// Populated only when `show_dependency_tree` was true in the request AND a
    /// dependency graph was built (`include_dependency_info` was true).
    pub dependency_tree: Option<DependencyTreeView>,
    /// Number of vulnerability findings suppressed by the baseline filter.
    /// Zero when no baseline was provided or no findings were suppressed.
    pub baseline_suppressed_count: usize,
    /// Dependency groups that were excluded during SBOM generation.
    /// Empty when no group filter was applied.
    pub applied_group_filter: Vec<String>,
}

impl SbomResponse {
    /// Returns how many vulnerabilities could not be evaluated because their
    /// details were not available (0 when the check did not run).
    pub fn unevaluated_vulnerability_count(&self) -> usize {
        self.vulnerability_check_result
            .as_ref()
            .map_or(0, |result| result.unevaluated_count())
    }

    pub fn builder() -> SbomResponseBuilder {
        SbomResponseBuilder::new()
    }
}

pub struct SbomResponseBuilder {
    enriched_packages: Vec<EnrichedPackage>,
    dependency_graph: Option<DependencyGraph>,
    metadata: Option<SbomMetadata>,
    has_vulnerabilities_above_threshold: bool,
    vulnerability_check_result: Option<VulnerabilityCheckResult>,
    license_compliance_result: Option<LicenseComplianceResult>,
    has_license_violations: bool,
    upgrade_recommendations: Option<Vec<UpgradeRecommendation>>,
    abandoned_packages_report: Option<AbandonedPackagesReport>,
    non_pypi_packages_report: Option<NonPyPiPackagesReport>,
    python_compatibility_report: Option<PythonCompatibilityReport>,
    yanked_packages_report: Option<YankedPackagesReport>,
    fresh_release_report: Option<FreshReleaseReport>,
    explain_view: Option<ExplainView>,
    dependency_tree: Option<DependencyTreeView>,
    baseline_suppressed_count: usize,
    applied_group_filter: Vec<String>,
}

impl SbomResponseBuilder {
    pub fn new() -> Self {
        Self {
            enriched_packages: Vec::new(),
            dependency_graph: None,
            metadata: None,
            has_vulnerabilities_above_threshold: false,
            vulnerability_check_result: None,
            license_compliance_result: None,
            has_license_violations: false,
            upgrade_recommendations: None,
            abandoned_packages_report: None,
            non_pypi_packages_report: None,
            python_compatibility_report: None,
            yanked_packages_report: None,
            fresh_release_report: None,
            explain_view: None,
            dependency_tree: None,
            baseline_suppressed_count: 0,
            applied_group_filter: Vec::new(),
        }
    }

    pub fn enriched_packages(mut self, packages: Vec<EnrichedPackage>) -> Self {
        self.enriched_packages = packages;
        self
    }

    #[cfg(test)]
    pub fn add_enriched_package(mut self, package: EnrichedPackage) -> Self {
        self.enriched_packages.push(package);
        self
    }

    pub fn dependency_graph(mut self, graph: DependencyGraph) -> Self {
        self.dependency_graph = Some(graph);
        self
    }

    pub fn metadata(mut self, metadata: SbomMetadata) -> Self {
        self.metadata = Some(metadata);
        self
    }

    pub fn has_vulnerabilities_above_threshold(mut self, value: bool) -> Self {
        self.has_vulnerabilities_above_threshold = value;
        self
    }

    pub fn vulnerability_check_result(mut self, result: VulnerabilityCheckResult) -> Self {
        self.vulnerability_check_result = Some(result);
        self
    }

    pub fn license_compliance_result(mut self, result: LicenseComplianceResult) -> Self {
        self.license_compliance_result = Some(result);
        self
    }

    pub fn has_license_violations(mut self, value: bool) -> Self {
        self.has_license_violations = value;
        self
    }

    pub fn upgrade_recommendations(mut self, recommendations: Vec<UpgradeRecommendation>) -> Self {
        self.upgrade_recommendations = Some(recommendations);
        self
    }

    pub fn abandoned_packages_report(mut self, report: AbandonedPackagesReport) -> Self {
        self.abandoned_packages_report = Some(report);
        self
    }

    pub fn non_pypi_packages_report(mut self, report: NonPyPiPackagesReport) -> Self {
        self.non_pypi_packages_report = Some(report);
        self
    }

    /// Sets the Python version compatibility report.
    pub fn python_compatibility_report(mut self, report: PythonCompatibilityReport) -> Self {
        self.python_compatibility_report = Some(report);
        self
    }

    /// Sets the yanked packages report.
    pub fn yanked_packages_report(mut self, report: YankedPackagesReport) -> Self {
        self.yanked_packages_report = Some(report);
        self
    }

    /// Sets the fresh release report.
    pub fn fresh_release_report(mut self, report: FreshReleaseReport) -> Self {
        self.fresh_release_report = Some(report);
        self
    }

    /// Sets the `--explain` dependency-path view.
    pub fn explain_view(mut self, view: ExplainView) -> Self {
        self.explain_view = Some(view);
        self
    }

    /// Sets the `--show-dependency-tree` visualization.
    pub fn dependency_tree(mut self, tree: DependencyTreeView) -> Self {
        self.dependency_tree = Some(tree);
        self
    }

    /// Sets the count of vulnerability findings suppressed by the baseline filter.
    pub fn baseline_suppressed_count(mut self, count: usize) -> Self {
        self.baseline_suppressed_count = count;
        self
    }

    pub fn applied_group_filter(mut self, groups: Vec<String>) -> Self {
        self.applied_group_filter = groups;
        self
    }

    pub fn build(self) -> Result<SbomResponse, SbomError> {
        let metadata = self.metadata.ok_or_else(|| SbomError::Validation {
            message: "metadata is required".into(),
        })?;

        Ok(SbomResponse {
            enriched_packages: self.enriched_packages,
            dependency_graph: self.dependency_graph,
            metadata,
            has_vulnerabilities_above_threshold: self.has_vulnerabilities_above_threshold,
            vulnerability_check_result: self.vulnerability_check_result,
            license_compliance_result: self.license_compliance_result,
            has_license_violations: self.has_license_violations,
            upgrade_recommendations: self.upgrade_recommendations,
            abandoned_packages_report: self.abandoned_packages_report,
            non_pypi_packages_report: self.non_pypi_packages_report,
            python_compatibility_report: self.python_compatibility_report,
            yanked_packages_report: self.yanked_packages_report,
            fresh_release_report: self.fresh_release_report,
            explain_view: self.explain_view,
            dependency_tree: self.dependency_tree,
            baseline_suppressed_count: self.baseline_suppressed_count,
            applied_group_filter: self.applied_group_filter,
        })
    }
}

impl Default for SbomResponseBuilder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sbom_generation::domain::Package;
    use crate::sbom_generation::services::SbomGenerator;

    fn create_test_enriched_package(name: &str, version: &str) -> EnrichedPackage {
        let package = Package::new(name.to_string(), version.to_string()).unwrap();
        EnrichedPackage::new(package, Some("MIT".to_string()), None)
    }

    #[test]
    fn test_builder_with_metadata_only() {
        let metadata = SbomGenerator::generate_default_metadata();
        let response = SbomResponse::builder()
            .metadata(metadata)
            .build()
            .expect("should build with metadata only");

        assert!(response.enriched_packages.is_empty());
        assert!(response.dependency_graph.is_none());
        assert!(!response.has_vulnerabilities_above_threshold);
        assert!(response.vulnerability_check_result.is_none());
        assert!(response.license_compliance_result.is_none());
        assert!(!response.has_license_violations);
        assert!(response.explain_view.is_none());
        assert!(response.dependency_tree.is_none());
    }

    #[test]
    fn test_builder_fails_without_metadata() {
        let result = SbomResponse::builder().build();

        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.to_string().contains("metadata is required"));
    }

    #[test]
    fn test_builder_with_enriched_packages() {
        let response = SbomResponse::builder()
            .add_enriched_package(create_test_enriched_package("requests", "2.31.0"))
            .add_enriched_package(create_test_enriched_package("certifi", "2024.2.2"))
            .metadata(SbomGenerator::generate_default_metadata())
            .build()
            .expect("should build with packages");

        assert_eq!(response.enriched_packages.len(), 2);
    }

    #[test]
    fn test_builder_enriched_packages_bulk() {
        let packages = vec![
            create_test_enriched_package("pkg1", "1.0.0"),
            create_test_enriched_package("pkg2", "2.0.0"),
        ];

        let response = SbomResponse::builder()
            .enriched_packages(packages)
            .metadata(SbomGenerator::generate_default_metadata())
            .build()
            .expect("should build with bulk packages");

        assert_eq!(response.enriched_packages.len(), 2);
    }

    #[test]
    fn test_builder_with_vulnerability_flags() {
        let response = SbomResponse::builder()
            .metadata(SbomGenerator::generate_default_metadata())
            .has_vulnerabilities_above_threshold(true)
            .has_license_violations(true)
            .build()
            .expect("should build with flags");

        assert!(response.has_vulnerabilities_above_threshold);
        assert!(response.has_license_violations);
    }

    #[test]
    fn test_builder_default() {
        let builder = SbomResponseBuilder::default();
        let result = builder
            .metadata(SbomGenerator::generate_default_metadata())
            .build();
        assert!(result.is_ok());
    }
}
