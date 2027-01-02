//! SBOM read model for query operations
//!
//! This module provides the main read model struct that aggregates
//! all SBOM data in a query-optimized format.

use super::abandoned_package::AbandonedPackagesReport;
use super::component_view::ComponentView;
use super::dependency_tree_view::DependencyTreeView;
use super::dependency_view::DependencyView;
use super::explain_view::ExplainView;
use super::fresh_release::FreshReleaseReport;
use super::license_compliance_view::LicenseComplianceView;
use super::minimum_elements_report::MinimumElementsReport;
use super::non_pypi_package::NonPyPiPackagesReport;
use super::python_compatibility::PythonCompatibilityReport;
use super::resolution_guide_view::ResolutionGuideView;
use super::upgrade_recommendation_view::UpgradeRecommendationView;
use super::vulnerability_view::VulnerabilityReportView;
use super::yanked_package::YankedPackagesReport;

/// Main read model for SBOM data
///
/// This struct provides a denormalized, query-optimized view of SBOM data
/// following the CQRS-lite pattern.
#[derive(Debug, Clone)]
pub struct SbomReadModel {
    /// SBOM metadata
    pub metadata: SbomMetadataView,
    /// List of components
    pub components: Vec<ComponentView>,
    /// Dependency information
    pub dependencies: Option<DependencyView>,
    /// Vulnerability report
    pub vulnerabilities: Option<VulnerabilityReportView>,
    /// License compliance report
    pub license_compliance: Option<LicenseComplianceView>,
    /// Resolution guide for vulnerable transitive dependencies
    pub resolution_guide: Option<ResolutionGuideView>,
    /// Upgrade recommendations for vulnerable transitive dependencies.
    /// Populated only when `suggest_fix` was true in the request.
    pub upgrade_recommendations: Option<UpgradeRecommendationView>,
    /// Abandoned packages report.
    /// Populated only when `check_abandoned` was true in the request.
    pub abandoned_packages: Option<AbandonedPackagesReport>,
    /// Non-PyPI packages report.
    /// Populated only when `check_non_pypi` was true in the request.
    pub non_pypi_packages: Option<NonPyPiPackagesReport>,
    /// Python version compatibility report.
    /// Populated only when `target_python` was set in the request.
    pub python_compatibility: Option<PythonCompatibilityReport>,
    /// Yanked packages report.
    /// Populated only when `check_yanked` was true in the request.
    pub yanked_packages: Option<YankedPackagesReport>,
    /// Fresh release report.
    /// Populated only when `check_fresh_releases` was true in the request.
    pub fresh_releases: Option<FreshReleaseReport>,
    /// Dependency path trace for `--explain`.
    /// Populated only when `explain_package` was set in the request AND a
    /// dependency graph was built.
    pub explain_view: Option<ExplainView>,
    /// Dependency tree visualization for `--show-dependency-tree`.
    /// Populated only when `show_dependency_tree` was true in the request AND a
    /// dependency graph was built.
    pub dependency_tree: Option<DependencyTreeView>,
    /// Number of vulnerability findings suppressed by the baseline filter.
    /// Zero when no baseline was provided or no findings were suppressed.
    pub baseline_suppressed_count: usize,
    /// Dependency groups that were excluded during generation. Empty = no filter.
    pub applied_group_filter: Vec<String>,
    /// Minimum-elements validation report.
    /// Populated only when `--check-minimum-elements` was set.
    pub minimum_elements: Option<MinimumElementsReport>,
}

/// Optional generation-environment context for SBOM metadata.
///
/// Each field is `None` when the data could not be gathered
/// (e.g. not in a git repo, lockfile unreadable, uv not installed).
#[derive(Debug, Clone, Default)]
pub struct GenerationContext {
    pub git_commit: Option<String>,
    pub lockfile_sha256: Option<String>,
    pub uv_version: Option<String>,
}

/// View representation of SBOM metadata
#[derive(Debug, Clone)]
pub struct SbomMetadataView {
    /// Timestamp when the SBOM was created
    pub timestamp: String,
    /// Name of the tool that generated the SBOM
    pub tool_name: String,
    /// Version of the tool
    pub tool_version: String,
    /// Serial number of the SBOM
    pub serial_number: String,
    /// The main project component being analyzed
    pub component: Option<MetadataComponentView>,
    /// Generation context metadata (git commit, lockfile hash, uv version).
    pub generation_context: GenerationContext,
}

/// View representation of the main project component in metadata
#[derive(Debug, Clone)]
pub struct MetadataComponentView {
    /// Component name (project name)
    pub name: String,
    /// Component version
    pub version: String,
}
