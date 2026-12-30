//! Read models for CQRS-lite pattern
//!
//! This module contains view-optimized structs that provide
//! a denormalized representation of domain data for queries.

pub mod abandoned_package;
pub mod component_view;
pub mod cve_delta_view;
pub mod dependency_tree_view;
pub mod dependency_view;
pub mod explain_view;
pub mod fresh_release;
pub mod incident_report;
pub mod license_compliance_view;
pub mod minimum_elements_report;
pub mod non_pypi_package;
pub mod python_compatibility;
pub mod resolution_guide_view;
pub mod sbom_read_model;
pub mod sbom_read_model_builder;
pub mod upgrade_recommendation_view;
pub mod version_jump_view;
pub mod vex;
pub mod vulnerability_view;
pub mod yanked_package;

#[allow(unused_imports)]
pub use abandoned_package::{AbandonedPackageView, AbandonedPackagesReport};
#[allow(unused_imports)]
pub use component_view::{component_bom_ref, ComponentView, LicenseView};
#[allow(unused_imports)]
pub use cve_delta_view::{CveDeltaEntry, CveDeltaView};
#[allow(unused_imports)]
pub use dependency_tree_view::{DependencyTreeNodeView, DependencyTreeView};
#[allow(unused_imports)]
pub use dependency_view::DependencyView;
#[allow(unused_imports)]
pub use explain_view::ExplainView;
#[allow(unused_imports)]
pub use fresh_release::{FreshReleaseReport, FreshReleaseView};
#[allow(unused_imports)]
pub use license_compliance_view::{
    LicenseComplianceSummary, LicenseComplianceView, LicenseViolationView, LicenseWarningView,
};
pub use minimum_elements_report::{FieldStatus, MinimumElementsFieldEntry, MinimumElementsReport};
#[allow(unused_imports)]
pub use non_pypi_package::{NonPyPiPackageView, NonPyPiPackagesReport};
#[allow(unused_imports)]
pub use python_compatibility::{PythonCompatibilityReport, PythonIncompatibilityView};
#[allow(unused_imports)]
pub use resolution_guide_view::{IntroducedByView, ResolutionEntryView, ResolutionGuideView};
#[allow(unused_imports)]
pub use sbom_read_model::{
    GenerationContext, MetadataComponentView, SbomMetadataView, SbomReadModel,
};
#[allow(unused_imports)]
pub use sbom_read_model_builder::SbomReadModelBuilder;
#[allow(unused_imports)]
pub use upgrade_recommendation_view::{
    ConstraintOutcomeView, ConstraintSuggestionView, UpgradeEntryView, UpgradeRecommendationView,
};
pub use version_jump_view::VersionJumpView;
pub use vex::{VexDocument, VexStatement, VexStatementSource};
#[allow(unused_imports)]
pub use vulnerability_view::{
    SeverityView, VulnerabilityCountsBySeverity, VulnerabilityReportView, VulnerabilitySummary,
    VulnerabilityView,
};
#[allow(unused_imports)]
pub use yanked_package::{YankedPackageView, YankedPackagesReport};
