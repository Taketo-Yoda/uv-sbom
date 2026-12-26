//! uv-sbom - SBOM generation tool for uv projects
//!
//! **This library target is internal and is not a supported API.** uv-sbom ships only
//! as a CLI binary. The `uv_sbom` library crate exists so that the integration tests in
//! `tests/` can reach internal modules. Any `pub` item or path here (including
//! `prelude`) may be moved, renamed, or removed in any release without notice,
//! deprecation, or a CHANGELOG entry. Do not depend on this crate as a library.
//!
//! # Architecture
//!
//! The code follows hexagonal architecture and Domain-Driven Design principles,
//! organized into the following layers:
//!
//! - **Domain Layer** (`sbom_generation`): Pure business logic and domain models
//! - **Application Layer** (`application`): Use cases and application services
//! - **Ports** (`ports`): Interface definitions for infrastructure
//! - **Adapters** (`adapters`): Concrete implementations of ports
//! - **Shared** (`shared`): Common utilities and error types

pub mod adapters;
pub mod application;
pub mod cli;
pub mod config;
pub mod i18n;
pub mod ports;
pub mod sbom_generation;
pub mod shared;

/// Prelude module for convenient imports
pub mod prelude {
    pub use crate::adapters::outbound::console::StderrProgressReporter;
    pub use crate::adapters::outbound::factories::{
        FormatterFactory, PresenterFactory, PresenterType,
    };
    pub use crate::adapters::outbound::filesystem::{
        FileSystemReader, FileSystemWriter, StdoutPresenter,
    };
    pub use crate::adapters::outbound::formatters::{
        CycloneDxFormatter, MarkdownFormatter, SarifFormatter,
    };
    pub use crate::adapters::outbound::network::PyPiLicenseRepository;
    pub use crate::application::dto::{
        OutputFormat, SbomRequest, SbomRequestBuilder, SbomResponse,
    };
    pub use crate::application::ports::SbomFormatter;
    pub use crate::application::use_cases::{GenerateSbomUseCase, OptionalPorts, RequiredPorts};
    pub use crate::ports::outbound::{
        GroupRoots, LicenseRepository, LockfileParseResult, LockfileReader, OutputPresenter,
        PackageSourceKind, PackageSourceMap, ProgressReporter, ProjectConfigReader,
    };
    pub use crate::sbom_generation::domain::{
        DependencyGraph, LicenseInfo, Package, PackageName, SbomMetadata,
    };
    pub use crate::sbom_generation::policies::LicensePriority;
    pub use crate::sbom_generation::services::{DependencyAnalyzer, SbomGenerator};
    pub use crate::shared::Result;
}
