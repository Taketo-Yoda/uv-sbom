use crate::application::read_models::abandoned_package::AbandonedPackagesReport;
use crate::application::read_models::dependency_tree_view::DependencyTreeView;
use crate::application::read_models::explain_view::ExplainView;
use crate::application::read_models::fresh_release::FreshReleaseReport;
use crate::application::read_models::non_pypi_package::NonPyPiPackagesReport;
use crate::application::read_models::python_compatibility::PythonCompatibilityReport;
use crate::application::read_models::yanked_package::YankedPackagesReport;
use crate::sbom_generation::domain::license_policy::LicenseComplianceResult;
use crate::sbom_generation::domain::services::VulnerabilityCheckResult;

/// Bundles optional check and report results to reduce parameter counts
/// in `build_response` and `build_with_project`.
#[derive(Default)]
pub struct CheckResults {
    pub vulnerability_check_result: Option<VulnerabilityCheckResult>,
    pub license_compliance_result: Option<LicenseComplianceResult>,
    pub abandoned_packages_report: Option<AbandonedPackagesReport>,
    pub non_pypi_packages_report: Option<NonPyPiPackagesReport>,
    pub python_compatibility_report: Option<PythonCompatibilityReport>,
    pub yanked_packages_report: Option<YankedPackagesReport>,
    pub fresh_release_report: Option<FreshReleaseReport>,
    pub explain_view: Option<ExplainView>,
    pub dependency_tree: Option<DependencyTreeView>,
    pub baseline_suppressed_count: usize,
}
