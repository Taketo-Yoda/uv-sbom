pub mod advisory;
pub mod baseline;
pub mod cve_ignore_rule;
pub mod dependency_diff;
pub mod dependency_graph;
pub mod enriched_package;
pub mod exploitability;
pub mod incident_target;
pub mod license_info;
pub mod license_policy;
pub mod minimum_elements_profile;
pub mod package;
pub mod resolution_guide;
pub mod sbom_metadata;
pub mod services;
pub mod upgrade_recommendation;
pub mod uv_lock_simulator;
pub mod vulnerability;

#[allow(unused_imports)]
pub use baseline::{BaselineEntry, VulnerabilityBaseline};
// Note: These will be used in subsequent subtasks of the dependency-diff feature (#224)
pub use cve_ignore_rule::CveIgnoreRule;
#[allow(unused_imports)]
pub use dependency_diff::{ChangeType, DependencyDiff, DiffSummary, PackageChange};
#[allow(unused_imports)]
pub use dependency_graph::{DependencyGraph, PathSearchResult};
pub use enriched_package::EnrichedPackage;
#[allow(unused_imports)]
pub use exploitability::ExploitabilityInfo;
pub use license_info::LicenseInfo;
pub use minimum_elements_profile::{MinimumElementsProfile, RequiredFieldId};
// Note: These types are used within the application layer via full paths
#[allow(unused_imports)]
pub use license_policy::{
    LicenseComplianceResult, LicensePolicy, LicenseViolation, LicenseWarning,
    UnknownLicenseHandling, ViolationReason,
};
pub use package::{Package, PackageName};
// Note: These will be used in subsequent subtasks (Issue #221 sub-tasks 2-4)
#[allow(unused_imports)]
pub use resolution_guide::{IntroducedBy, ResolutionEntry};
pub use sbom_metadata::SbomMetadata;
#[allow(unused_imports)]
pub use services::GroupReachabilityAnalyzer;
// Note: ResolutionAnalyzer will be used in subsequent subtasks (Issue #221 sub-tasks 3-4)
#[allow(unused_imports)]
pub use services::ResolutionAnalyzer;
// Note: These will be used in subsequent subtasks of the dependency-diff feature (#224)
#[allow(unused_imports)]
pub use services::DependencyDiffAnalyzer;
// Note: These will be used in subsequent subtasks (Issue #94, #95)
#[allow(unused_imports)]
pub use services::{ThresholdConfig, VulnerabilityCheckResult, VulnerabilityChecker};
// Note: These will be used in subsequent subtasks (Subtask 2-8)
#[allow(unused_imports)]
pub use upgrade_recommendation::{ConstraintOutcome, ConstraintSuggestion, UpgradeRecommendation};
pub use uv_lock_simulator::{SimulationResult, TargetedSimulationOutcome, UvLockSimulator};
// Note: These will be used in subsequent subtasks (Subtask 2-8)
#[allow(unused_imports)]
pub use vulnerability::{CvssScore, PackageVulnerabilities, Severity, Vulnerability};
