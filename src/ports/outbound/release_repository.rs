use crate::sbom_generation::domain::advisory::ReleaseStatus;
use crate::shared::Result;
use async_trait::async_trait;
use chrono::{DateTime, Utc};

/// Port for querying release metadata of a specific package version
///
/// Used by `--incident` mode to answer "is the fixed version installable?".
/// `--check-yanked` (#957) reuses the same `PyPiReleaseClient` adapter but
/// through a separate `YankedStatusRepository` port, because (a)
/// `ReleaseStatus::Yanked` carries no reason, while `YankedStatus` does, and
/// (b) incident mode classifies "yanked" as `info.yanked || all files yanked`,
/// while `--check-yanked` uses only the version-level `info.yanked`.
///
/// # Security Considerations
/// - Callers must pass only packages sourced from the public index; an
///   implementation queries whatever name it is given, so filtering out
///   internal/private package names is the caller's responsibility
/// - Implementations should have timeout mechanisms
///
/// # Implementation Notes
/// - `release_status`: only a definitive "not published" answer (HTTP 404) maps
///   to `ReleaseStatus::NotFound`. Network failures and other error statuses are
///   errors, never `NotFound`.
/// - `latest_upload_time`: HTTP 404 is an error, so callers can tell a version
///   missing from the index apart from one whose upload time is unknown.
#[async_trait]
pub trait ReleaseRepository: Send + Sync {
    /// Returns whether `version` of `package_name` is released, yanked, or missing
    ///
    /// # Arguments
    /// * `package_name` - Package name (case-insensitive on PyPI)
    /// * `version` - Exact version string
    ///
    /// # Errors
    /// Returns error if:
    /// - The name or version is not a valid URL component
    /// - Network request fails or times out
    /// - The API returns a non-404 error status
    /// - API response is invalid
    async fn release_status(&self, package_name: &str, version: &str) -> Result<ReleaseStatus>;

    /// Returns when the most recent file of `version` of `package_name` was uploaded
    ///
    /// A version can have several files (wheels, sdist) uploaded at different
    /// times. The latest one is returned, so a file added to an old release
    /// later on also counts as a recent upload.
    ///
    /// # Arguments
    /// * `package_name` - Package name (case-insensitive on PyPI)
    /// * `version` - Exact version string
    ///
    /// # Returns
    /// `None` when the version exists but has no usable upload time (no files,
    /// or every timestamp is missing or malformed). Callers must treat it as
    /// unknown, not as old or recent.
    ///
    /// # Errors
    /// Returns error if:
    /// - The name or version is not a valid URL component
    /// - Network request fails or times out
    /// - The version is not found on the index (HTTP 404)
    /// - The API returns another error status
    /// - API response is invalid
    async fn latest_upload_time(
        &self,
        package_name: &str,
        version: &str,
    ) -> Result<Option<DateTime<Utc>>>;
}

/// Dummy implementation for the unit type.
/// Used when `--check-fresh-releases` is not enabled: `Option<()>` avoids a real client.
#[async_trait]
impl ReleaseRepository for () {
    async fn release_status(&self, _package_name: &str, _version: &str) -> Result<ReleaseStatus> {
        unreachable!("ReleaseRepository not configured")
    }

    async fn latest_upload_time(
        &self,
        _package_name: &str,
        _version: &str,
    ) -> Result<Option<DateTime<Utc>>> {
        unreachable!("ReleaseRepository not configured")
    }
}
