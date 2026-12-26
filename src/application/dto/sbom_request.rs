use crate::config::IgnoreCve;
use crate::i18n::Locale;
use crate::sbom_generation::domain::baseline::VulnerabilityBaseline;
use crate::sbom_generation::domain::license_policy::LicensePolicy;
use crate::sbom_generation::domain::vulnerability::Severity;
use crate::sbom_generation::domain::CveIgnoreRule;
use crate::shared::error::SbomError;
use crate::shared::Result;
use std::path::PathBuf;

/// SbomRequest - Internal request DTO for SBOM generation use case
///
/// This DTO represents the internal request structure used within
/// the application layer. It may differ from the external API request.
#[derive(Debug, Clone)]
pub struct SbomRequest {
    /// Path to the project directory containing uv.lock
    pub project_path: PathBuf,
    /// Whether to include dependency graph information
    pub include_dependency_info: bool,
    /// Patterns for excluding packages from the SBOM
    pub exclude_patterns: Vec<String>,
    /// Whether to perform dry-run validation only (skip network operations and output generation)
    pub dry_run: bool,
    /// Whether to check for vulnerabilities using OSV API
    pub check_cve: bool,
    /// Severity threshold for vulnerability filtering
    pub severity_threshold: Option<Severity>,
    /// CVSS threshold for vulnerability filtering
    pub cvss_threshold: Option<f32>,
    /// CVE IDs to ignore during vulnerability checks
    pub ignore_cves: Vec<CveIgnoreRule>,
    /// Whether to check license compliance
    pub check_license: bool,
    /// License compliance policy (only used when check_license is true)
    pub license_policy: Option<LicensePolicy>,
    /// Whether to suggest direct dependency upgrade versions to fix transitive vulnerabilities.
    /// Only meaningful when `check_cve` is true.
    pub suggest_fix: bool,
    /// Whether to check for abandoned/unmaintained packages.
    pub check_abandoned: bool,
    /// Inactivity threshold in days for abandoned-package detection.
    /// Only meaningful when `check_abandoned` is true.
    pub abandoned_threshold_days: u64,
    /// Whether to detect packages sourced from non-PyPI origins.
    pub check_non_pypi: bool,
    /// Whether to check for yanked package versions on PyPI.
    pub check_yanked: bool,
    /// Whether to check for locked package versions published to PyPI recently.
    pub check_fresh_releases: bool,
    /// Age threshold in days for fresh-release detection.
    /// Only meaningful when `check_fresh_releases` is true.
    pub fresh_release_days: u64,
    /// Whether to enrich CVE results with EPSS scores and CISA KEV status.
    pub check_exploitability: bool,
    /// Dependency group names to exclude from the SBOM (e.g. ["dev", "lint"]).
    /// Empty = no group filtering.
    pub exclude_groups: Vec<String>,
    /// Workspace member this request scans (`--workspace`), or `None` for a
    /// single project. Selects the member's group-exclusion semantics (#1001).
    pub workspace_member: Option<String>,
    /// Target Python version for compatibility checking (PEP 440 format, e.g. "3.13").
    /// `None` disables the check.
    pub target_python: Option<String>,
    /// Package name to trace dependency paths to (`--explain`).
    /// `None` disables path tracing.
    pub explain_package: Option<String>,
    /// Whether to build the `--show-dependency-tree` visualization.
    pub show_dependency_tree: bool,
    /// Resolved depth limit for the dependency tree visualization.
    /// Only meaningful when `show_dependency_tree` is true. Defaults to 3.
    pub dependency_tree_depth: usize,
    /// Vulnerability baseline for suppressing previously-accepted findings.
    /// `None` disables baseline filtering.
    pub baseline: Option<VulnerabilityBaseline>,
    /// Output locale for human-readable formats
    pub locale: Locale,
}

impl SbomRequest {
    /// Creates a new SbomRequestBuilder for constructing SbomRequest instances.
    ///
    /// This is the recommended way to create SbomRequest instances.
    ///
    /// # Example
    ///
    /// ```
    /// use uv_sbom::application::dto::SbomRequest;
    ///
    /// let request = SbomRequest::builder()
    ///     .project_path(".")
    ///     .build()
    ///     .unwrap();
    /// ```
    pub fn builder() -> SbomRequestBuilder {
        SbomRequestBuilder::new()
    }
}

/// Builder for SbomRequest that enables stepwise construction of request objects.
///
/// This implements the Builder pattern for creating SbomRequest instances
/// with sensible defaults and a fluent API.
///
/// # Example
///
/// ```
/// use uv_sbom::application::dto::SbomRequest;
///
/// // Simple usage - only project_path is required
/// let request = SbomRequest::builder()
///     .project_path(".")
///     .build()
///     .unwrap();
///
/// // With options
/// let request = SbomRequest::builder()
///     .project_path("/path/to/project")
///     .include_dependency_info(true)
///     .check_cve(true)
///     .exclude_patterns(vec!["test-*".to_string()])
///     .build()
///     .unwrap();
/// ```
#[derive(Debug, Clone)]
pub struct SbomRequestBuilder {
    project_path: Option<PathBuf>,
    include_dependency_info: bool,
    exclude_patterns: Vec<String>,
    dry_run: bool,
    check_cve: bool,
    severity_threshold: Option<Severity>,
    cvss_threshold: Option<f32>,
    ignore_cves: Vec<CveIgnoreRule>,
    check_license: bool,
    license_policy: Option<LicensePolicy>,
    suggest_fix: bool,
    check_abandoned: bool,
    abandoned_threshold_days: u64,
    check_non_pypi: bool,
    check_yanked: bool,
    check_fresh_releases: bool,
    fresh_release_days: u64,
    check_exploitability: bool,
    exclude_groups: Vec<String>,
    workspace_member: Option<String>,
    target_python: Option<String>,
    explain_package: Option<String>,
    show_dependency_tree: bool,
    dependency_tree_depth: usize,
    baseline: Option<VulnerabilityBaseline>,
    locale: Locale,
}

impl SbomRequestBuilder {
    /// Creates a new SbomRequestBuilder with default values.
    ///
    /// Default values:
    /// - project_path: None (required)
    /// - include_dependency_info: false
    /// - exclude_patterns: empty Vec
    /// - dry_run: false
    /// - check_cve: false
    /// - severity_threshold: None
    /// - cvss_threshold: None
    pub fn new() -> Self {
        Self {
            project_path: None,
            include_dependency_info: false,
            exclude_patterns: Vec::new(),
            dry_run: false,
            check_cve: false,
            severity_threshold: None,
            cvss_threshold: None,
            ignore_cves: Vec::new(),
            check_license: false,
            license_policy: None,
            suggest_fix: false,
            check_abandoned: false,
            abandoned_threshold_days: 730,
            check_non_pypi: false,
            check_yanked: false,
            check_fresh_releases: false,
            fresh_release_days: 7,
            check_exploitability: false,
            exclude_groups: Vec::new(),
            workspace_member: None,
            target_python: None,
            explain_package: None,
            show_dependency_tree: false,
            dependency_tree_depth: 3,
            baseline: None,
            locale: Locale::default(),
        }
    }

    /// Sets the project path (required).
    ///
    /// This is the path to the project directory containing uv.lock.
    pub fn project_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.project_path = Some(path.into());
        self
    }

    /// Sets whether to include dependency graph information.
    pub fn include_dependency_info(mut self, include: bool) -> Self {
        self.include_dependency_info = include;
        self
    }

    /// Sets the exclusion patterns for filtering packages.
    pub fn exclude_patterns(mut self, patterns: Vec<String>) -> Self {
        self.exclude_patterns = patterns;
        self
    }

    /// Sets whether to perform dry-run validation only.
    pub fn dry_run(mut self, dry_run: bool) -> Self {
        self.dry_run = dry_run;
        self
    }

    /// Sets whether to check for vulnerabilities.
    pub fn check_cve(mut self, check: bool) -> Self {
        self.check_cve = check;
        self
    }

    /// Sets the severity threshold from an Option value.
    ///
    /// This is useful when the threshold comes from CLI arguments
    /// which may or may not be specified.
    pub fn severity_threshold_opt(mut self, severity: Option<Severity>) -> Self {
        self.severity_threshold = severity;
        self
    }

    /// Sets the CVSS threshold from an Option value.
    ///
    /// This is useful when the threshold comes from CLI arguments
    /// which may or may not be specified.
    pub fn cvss_threshold_opt(mut self, cvss: Option<f32>) -> Self {
        self.cvss_threshold = cvss;
        self
    }

    /// Sets the CVE IDs to ignore during vulnerability checks.
    pub fn ignore_cves(mut self, cves: Vec<CveIgnoreRule>) -> Self {
        self.ignore_cves = cves;
        self
    }

    /// Sets whether to check license compliance.
    pub fn check_license(mut self, check: bool) -> Self {
        self.check_license = check;
        self
    }

    /// Sets the license compliance policy.
    pub fn license_policy(mut self, policy: Option<LicensePolicy>) -> Self {
        self.license_policy = policy;
        self
    }

    /// Sets whether to suggest upgrade paths for vulnerable transitive dependencies.
    pub fn suggest_fix(mut self, suggest: bool) -> Self {
        self.suggest_fix = suggest;
        self
    }

    /// Sets whether to check for abandoned/unmaintained packages.
    pub fn check_abandoned(mut self, check: bool) -> Self {
        self.check_abandoned = check;
        self
    }

    /// Sets the inactivity threshold in days for abandoned-package detection.
    pub fn abandoned_threshold_days(mut self, days: u64) -> Self {
        self.abandoned_threshold_days = days;
        self
    }

    /// Sets whether to detect packages sourced from non-PyPI origins.
    pub fn check_non_pypi(mut self, check: bool) -> Self {
        self.check_non_pypi = check;
        self
    }

    /// Sets whether to check for yanked package versions on PyPI.
    pub fn check_yanked(mut self, check: bool) -> Self {
        self.check_yanked = check;
        self
    }

    /// Sets whether to check for locked package versions published to PyPI recently.
    pub fn check_fresh_releases(mut self, check: bool) -> Self {
        self.check_fresh_releases = check;
        self
    }

    /// Sets the age threshold in days for fresh-release detection.
    pub fn fresh_release_days(mut self, days: u64) -> Self {
        self.fresh_release_days = days;
        self
    }

    /// Sets whether to enrich CVE results with EPSS scores and CISA KEV status.
    pub fn check_exploitability(mut self, check: bool) -> Self {
        self.check_exploitability = check;
        self
    }

    /// Sets dependency group names to exclude from the SBOM (e.g. `["dev", "lint"]`).
    pub fn exclude_groups(mut self, groups: Vec<String>) -> Self {
        self.exclude_groups = groups;
        self
    }

    /// Sets the workspace member this request scans (`None` for a single project).
    pub fn workspace_member(mut self, member: Option<String>) -> Self {
        self.workspace_member = member;
        self
    }

    /// Sets the target Python version for compatibility checking (PEP 440 format).
    pub fn target_python(mut self, target: Option<String>) -> Self {
        self.target_python = target;
        self
    }

    /// Sets the package name to trace dependency paths to (`--explain`).
    pub fn explain_package(mut self, package: Option<String>) -> Self {
        self.explain_package = package;
        self
    }

    /// Sets whether to build the `--show-dependency-tree` visualization.
    pub fn show_dependency_tree(mut self, show: bool) -> Self {
        self.show_dependency_tree = show;
        self
    }

    /// Sets the depth limit for the dependency tree visualization.
    pub fn dependency_tree_depth(mut self, depth: usize) -> Self {
        self.dependency_tree_depth = depth;
        self
    }

    /// Sets the vulnerability baseline for suppressing previously-accepted findings.
    pub fn baseline(mut self, baseline: Option<VulnerabilityBaseline>) -> Self {
        self.baseline = baseline;
        self
    }

    /// Sets the output locale for human-readable formats.
    pub fn locale(mut self, locale: Locale) -> Self {
        self.locale = locale;
        self
    }

    /// Builds the SbomRequest, validating that all required fields are set.
    ///
    /// # Errors
    ///
    /// Returns an error if project_path is not set.
    pub fn build(self) -> Result<SbomRequest> {
        let project_path = self.project_path.ok_or_else(|| SbomError::Validation {
            message: "project_path is required".into(),
        })?;

        Ok(SbomRequest {
            project_path,
            include_dependency_info: self.include_dependency_info,
            exclude_patterns: self.exclude_patterns,
            dry_run: self.dry_run,
            check_cve: self.check_cve,
            severity_threshold: self.severity_threshold,
            cvss_threshold: self.cvss_threshold,
            ignore_cves: self.ignore_cves,
            check_license: self.check_license,
            license_policy: self.license_policy,
            suggest_fix: self.suggest_fix,
            check_abandoned: self.check_abandoned,
            abandoned_threshold_days: self.abandoned_threshold_days,
            check_non_pypi: self.check_non_pypi,
            check_yanked: self.check_yanked,
            check_fresh_releases: self.check_fresh_releases,
            fresh_release_days: self.fresh_release_days,
            check_exploitability: self.check_exploitability,
            exclude_groups: self.exclude_groups,
            workspace_member: self.workspace_member,
            target_python: self.target_python,
            explain_package: self.explain_package,
            show_dependency_tree: self.show_dependency_tree,
            dependency_tree_depth: self.dependency_tree_depth,
            baseline: self.baseline,
            locale: self.locale,
        })
    }
}

impl Default for SbomRequestBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Converts a config-file ignore entry into the domain's ignore rule.
impl From<&IgnoreCve> for CveIgnoreRule {
    fn from(entry: &IgnoreCve) -> Self {
        Self {
            id: entry.id.clone(),
            reason: entry.reason.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cve_ignore_rule_from_ignore_cve_copies_id_and_reason() {
        let with_reason = IgnoreCve {
            id: "CVE-2024-1".to_string(),
            reason: Some("not reachable".to_string()),
        };
        let without_reason = IgnoreCve {
            id: "CVE-2024-2".to_string(),
            reason: None,
        };
        assert_eq!(
            CveIgnoreRule::from(&with_reason),
            CveIgnoreRule {
                id: "CVE-2024-1".to_string(),
                reason: Some("not reachable".to_string()),
            }
        );
        assert_eq!(
            CveIgnoreRule::from(&without_reason),
            CveIgnoreRule {
                id: "CVE-2024-2".to_string(),
                reason: None,
            }
        );
    }

    #[test]
    fn test_builder_with_only_project_path() {
        let request = SbomRequest::builder()
            .project_path("/test/project")
            .build()
            .unwrap();

        assert_eq!(request.project_path, PathBuf::from("/test/project"));
        assert!(!request.include_dependency_info);
        assert!(request.exclude_patterns.is_empty());
        assert!(!request.dry_run);
        assert!(!request.check_cve);
        assert!(request.severity_threshold.is_none());
        assert!(request.cvss_threshold.is_none());
        assert!(request.ignore_cves.is_empty());
        assert!(request.exclude_groups.is_empty());
        assert!(request.workspace_member.is_none());
        assert!(request.explain_package.is_none());
    }

    #[test]
    fn test_exclude_groups_builder() {
        let request = SbomRequest::builder()
            .project_path("/test/project")
            .exclude_groups(vec!["dev".to_string(), "lint".to_string()])
            .build()
            .unwrap();

        assert_eq!(
            request.exclude_groups,
            vec!["dev".to_string(), "lint".to_string()]
        );
    }

    #[test]
    fn test_workspace_member_builder() {
        let request = SbomRequest::builder()
            .project_path("/ws")
            .workspace_member(Some("b".to_string()))
            .build()
            .unwrap();

        assert_eq!(request.workspace_member.as_deref(), Some("b"));
    }

    #[test]
    fn test_builder_without_project_path_fails() {
        let result = SbomRequest::builder().build();

        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.to_string().contains("project_path is required"));
    }

    #[test]
    fn test_builder_with_all_options() {
        let request = SbomRequest::builder()
            .project_path("/test/project")
            .include_dependency_info(true)
            .exclude_patterns(vec!["test-*".to_string()])
            .dry_run(true)
            .check_cve(true)
            .severity_threshold_opt(Some(Severity::High))
            .cvss_threshold_opt(Some(7.5))
            .ignore_cves(vec![CveIgnoreRule {
                id: "CVE-2024-1234".to_string(),
                reason: Some("test".to_string()),
            }])
            .build()
            .unwrap();

        assert_eq!(request.project_path, PathBuf::from("/test/project"));
        assert!(request.include_dependency_info);
        assert_eq!(request.exclude_patterns, vec!["test-*".to_string()]);
        assert!(request.dry_run);
        assert!(request.check_cve);
        assert_eq!(request.severity_threshold, Some(Severity::High));
        assert_eq!(request.cvss_threshold, Some(7.5));
        assert_eq!(request.ignore_cves.len(), 1);
        assert_eq!(request.ignore_cves[0].id, "CVE-2024-1234");
    }

    #[test]
    fn test_exclude_patterns_accumulates() {
        let request = SbomRequest::builder()
            .project_path("/test/project")
            .exclude_patterns(vec![
                "pattern1".to_string(),
                "pattern2".to_string(),
                "pattern3".to_string(),
            ])
            .build()
            .unwrap();

        assert_eq!(request.exclude_patterns.len(), 3);
        assert_eq!(
            request.exclude_patterns,
            vec!["pattern1", "pattern2", "pattern3"]
        );
    }

    #[test]
    fn test_exclude_patterns_replaces_previous() {
        let request = SbomRequest::builder()
            .project_path("/test/project")
            .exclude_patterns(vec!["old-pattern".to_string()])
            .exclude_patterns(vec!["new-pattern".to_string()])
            .build()
            .unwrap();

        assert_eq!(request.exclude_patterns, vec!["new-pattern".to_string()]);
    }

    #[test]
    fn test_severity_threshold_opt_with_some() {
        let request = SbomRequest::builder()
            .project_path("/test/project")
            .severity_threshold_opt(Some(Severity::Critical))
            .build()
            .unwrap();

        assert_eq!(request.severity_threshold, Some(Severity::Critical));
    }

    #[test]
    fn test_severity_threshold_opt_with_none() {
        let request = SbomRequest::builder()
            .project_path("/test/project")
            .severity_threshold_opt(None)
            .build()
            .unwrap();

        assert!(request.severity_threshold.is_none());
    }

    #[test]
    fn test_cvss_threshold_opt_with_some() {
        let request = SbomRequest::builder()
            .project_path("/test/project")
            .cvss_threshold_opt(Some(8.0))
            .build()
            .unwrap();

        assert_eq!(request.cvss_threshold, Some(8.0));
    }

    #[test]
    fn test_cvss_threshold_opt_with_none() {
        let request = SbomRequest::builder()
            .project_path("/test/project")
            .cvss_threshold_opt(None)
            .build()
            .unwrap();

        assert!(request.cvss_threshold.is_none());
    }

    #[test]
    fn test_builder_default_trait() {
        let builder = SbomRequestBuilder::default();
        let builder_new = SbomRequestBuilder::new();

        // Both should have same default state
        assert!(builder.project_path.is_none());
        assert!(builder_new.project_path.is_none());
        assert!(!builder.include_dependency_info);
        assert!(!builder_new.include_dependency_info);
    }

    #[test]
    fn test_project_path_accepts_string() {
        let request = SbomRequest::builder()
            .project_path("./relative/path")
            .build()
            .unwrap();

        assert_eq!(request.project_path, PathBuf::from("./relative/path"));
    }

    #[test]
    fn test_project_path_accepts_pathbuf() {
        let path = PathBuf::from("/absolute/path");
        let request = SbomRequest::builder()
            .project_path(path.clone())
            .build()
            .unwrap();

        assert_eq!(request.project_path, path);
    }

    #[test]
    fn test_explain_package_builder() {
        let request = SbomRequest::builder()
            .project_path("/test/project")
            .explain_package(Some("requests".to_string()))
            .build()
            .unwrap();

        assert_eq!(request.explain_package.as_deref(), Some("requests"));
    }

    #[test]
    fn test_explain_package_defaults_to_none() {
        let request = SbomRequest::builder()
            .project_path("/test/project")
            .build()
            .unwrap();

        assert!(request.explain_package.is_none());
    }

    #[test]
    fn test_show_dependency_tree_defaults_to_false_with_depth_3() {
        let request = SbomRequest::builder()
            .project_path("/test/project")
            .build()
            .unwrap();

        assert!(!request.show_dependency_tree);
        assert_eq!(request.dependency_tree_depth, 3);
    }

    #[test]
    fn test_show_dependency_tree_builder() {
        let request = SbomRequest::builder()
            .project_path("/test/project")
            .show_dependency_tree(true)
            .dependency_tree_depth(5)
            .build()
            .unwrap();

        assert!(request.show_dependency_tree);
        assert_eq!(request.dependency_tree_depth, 5);
    }
}
