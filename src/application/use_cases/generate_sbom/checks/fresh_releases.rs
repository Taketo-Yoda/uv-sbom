use super::super::GenerateSbomUseCase;
use crate::application::dto::SbomRequest;
use crate::application::read_models::FreshReleaseReport;
use crate::application::use_cases::CheckFreshReleasesUseCase;
use crate::i18n::Messages;
use crate::ports::outbound::{
    ExploitabilityRepository, LicenseRepository, LockfileReader, MaintenanceRepository,
    ProgressReporter, ProjectConfigReader, PythonCompatibilityRepository, ReleaseRepository,
    VulnerabilityRepository, YankedStatusRepository,
};
use crate::sbom_generation::domain::{DependencyGraph, Package, UvLockSimulator};
use crate::shared::Result;
use chrono::Utc;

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
    /// Checks for locked package versions published to PyPI within
    /// `fresh_release_days` when `check_fresh_releases` is enabled.
    ///
    /// Returns `None` when the check is disabled or no release repository is
    /// configured. The check is warning-only: findings never change the exit code.
    /// When `dependency_graph` is `None`, `is_direct` defaults to `false` for all
    /// packages — consistent with `check_yanked_if_requested`.
    pub(in crate::application::use_cases::generate_sbom) async fn check_fresh_releases_if_requested(
        &self,
        request: &SbomRequest,
        packages: &[Package],
        dependency_graph: Option<&DependencyGraph>,
    ) -> Result<Option<FreshReleaseReport>> {
        if !request.check_fresh_releases {
            return Ok(None);
        }
        let Some(repo) = &self.optional.release_repository else {
            return Ok(None);
        };

        let msgs = Messages::for_locale(self.locale);
        self.required
            .progress_reporter
            .report(msgs.progress_fetching_fresh_releases);

        let source_map = self
            .required
            .lockfile_reader
            .read_and_parse_package_sources(&request.project_path)?;
        let direct_names = Self::resolve_direct_names(dependency_graph);

        let report = CheckFreshReleasesUseCase::new(repo.clone())
            .check_with_progress(
                packages.to_vec(),
                &source_map,
                &direct_names,
                Utc::now(),
                request.fresh_release_days,
            )
            .await?;

        eprintln!(); // newline after progress bar

        let threshold = report.threshold_days.to_string();
        if report.is_empty() {
            self.required
                .progress_reporter
                .report_completion(&Messages::format(
                    msgs.progress_fresh_releases_none,
                    &[&threshold],
                ));
        } else {
            self.required
                .progress_reporter
                .report_error(&Messages::format(
                    msgs.progress_fresh_releases_found,
                    &[&report.total_count().to_string(), &threshold],
                ));
        }

        Ok(Some(report))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::use_cases::generate_sbom::tests::test_helpers::*;
    use crate::application::use_cases::test_doubles::MockReleaseRepository;
    use crate::ports::outbound::{PackageSourceKind, PackageSourceMap};
    use chrono::Duration;

    fn fresh_request(days: u64) -> SbomRequest {
        SbomRequest::builder()
            .project_path("/test/project")
            .check_fresh_releases(true)
            .fresh_release_days(days)
            .build()
            .unwrap()
    }

    fn repo() -> MockReleaseRepository {
        let now = Utc::now();
        MockReleaseRepository::with_upload_times([
            ("fresh", now - Duration::days(1)),
            ("old", now - Duration::days(30)),
        ])
    }

    fn packages() -> Vec<Package> {
        vec![pkg("fresh", "1.0.0"), pkg("old", "2.0.0")]
    }

    #[tokio::test]
    async fn test_check_fresh_releases_disabled_returns_none() {
        let use_case = UseCaseBuilder::default()
            .with_lockfile(packages())
            .with_release_repo(repo())
            .build();

        let result = use_case
            .check_fresh_releases_if_requested(&default_request(), &packages(), None)
            .await
            .unwrap();

        assert!(result.is_none());
    }

    #[tokio::test]
    async fn test_check_fresh_releases_no_repo_returns_none() {
        let use_case = UseCaseBuilder::default().with_lockfile(packages()).build();

        let result = use_case
            .check_fresh_releases_if_requested(&fresh_request(7), &packages(), None)
            .await
            .unwrap();

        assert!(result.is_none(), "No release repository configured → None");
    }

    #[tokio::test]
    async fn test_check_fresh_releases_reports_versions_within_threshold() {
        let use_case = UseCaseBuilder::default()
            .with_lockfile(packages())
            .with_release_repo(repo())
            .build();

        let report = use_case
            .check_fresh_releases_if_requested(&fresh_request(7), &packages(), None)
            .await
            .unwrap()
            .expect("check enabled with a repository → Some");

        assert_eq!(report.threshold_days, 7);
        assert_eq!(report.total_count(), 1);
        assert_eq!(report.findings[0].name, "fresh");
        assert_eq!(report.findings[0].version, "1.0.0");
    }

    #[tokio::test]
    async fn test_check_fresh_releases_uses_requested_threshold() {
        let use_case = UseCaseBuilder::default()
            .with_lockfile(packages())
            .with_release_repo(repo())
            .build();

        let report = use_case
            .check_fresh_releases_if_requested(&fresh_request(60), &packages(), None)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(report.threshold_days, 60);
        assert_eq!(report.total_count(), 2);
    }

    #[tokio::test]
    async fn test_check_fresh_releases_skips_non_pypi_packages() {
        let mut source_map = PackageSourceMap::new();
        source_map.insert(
            "fresh".to_string(),
            PackageSourceKind::Git("https://example.com/fresh.git".to_string()),
        );
        let use_case = UseCaseBuilder::default()
            .with_lockfile(packages())
            .with_source_map(source_map)
            .with_release_repo(repo())
            .build();

        let report = use_case
            .check_fresh_releases_if_requested(&fresh_request(7), &packages(), None)
            .await
            .unwrap()
            .unwrap();

        assert!(report.is_empty(), "Non-PyPI packages must not be checked");
    }

    #[tokio::test]
    async fn test_execute_populates_fresh_release_report() {
        let use_case = UseCaseBuilder::default()
            .with_lockfile(packages())
            .with_release_repo(repo())
            .build();

        let response = use_case.execute(fresh_request(7)).await.unwrap();

        let report = response
            .fresh_release_report
            .expect("fresh release report populated when enabled");
        assert_eq!(report.total_count(), 1);
    }

    #[tokio::test]
    async fn test_execute_omits_fresh_release_report_when_disabled() {
        let use_case = UseCaseBuilder::default()
            .with_lockfile(packages())
            .with_release_repo(repo())
            .build();

        let response = use_case.execute(default_request()).await.unwrap();

        assert!(response.fresh_release_report.is_none());
    }

    #[tokio::test]
    async fn test_check_fresh_releases_is_direct_from_dependency_graph() {
        use crate::sbom_generation::domain::{DependencyGraph, PackageName};

        let repo = MockReleaseRepository::with_upload_times([
            ("direct", Utc::now() - Duration::days(1)),
            ("transitive", Utc::now() - Duration::days(2)),
        ]);
        let packages = vec![pkg("direct", "1.0.0"), pkg("transitive", "1.0.0")];
        let use_case = UseCaseBuilder::default()
            .with_lockfile(packages.clone())
            .with_release_repo(repo)
            .build();

        let direct = vec![PackageName::new("direct".to_string()).unwrap()];
        let graph = DependencyGraph::new(direct, Default::default(), Default::default());

        let report = use_case
            .check_fresh_releases_if_requested(&fresh_request(7), &packages, Some(&graph))
            .await
            .unwrap()
            .unwrap();

        assert_eq!(report.total_count(), 2);
        let direct = report.findings.iter().find(|f| f.name == "direct").unwrap();
        let transitive = report
            .findings
            .iter()
            .find(|f| f.name == "transitive")
            .unwrap();
        assert!(direct.is_direct);
        assert!(!transitive.is_direct);
    }

    #[tokio::test]
    async fn test_check_fresh_releases_without_graph_marks_all_transitive() {
        let use_case = UseCaseBuilder::default()
            .with_lockfile(packages())
            .with_release_repo(repo())
            .build();

        let report = use_case
            .check_fresh_releases_if_requested(&fresh_request(7), &packages(), None)
            .await
            .unwrap()
            .unwrap();

        assert!(report.findings.iter().all(|f| !f.is_direct));
    }
}
