use super::progress_bar::ProgressBarHandle;
use crate::application::read_models::{FreshReleaseReport, FreshReleaseView};
use crate::ports::outbound::{is_pypi_sourced, PackageSourceMap, ReleaseRepository};
use crate::sbom_generation::domain::Package;
use crate::shared::Result;
use chrono::{DateTime, Duration, Utc};
use futures::stream::{self, StreamExt};
use std::collections::HashSet;
use std::sync::atomic::Ordering;

const MAX_CONCURRENT: usize = 10;

type FetchOutcome = (Package, std::result::Result<Option<DateTime<Utc>>, String>);

/// Use case for detecting locked package versions published to PyPI recently.
///
/// Fetches the upload time of every PyPI-sourced locked version in parallel and
/// reports the versions published less than `threshold_days` before the
/// reference time. Per-package fetch failures and unknown upload times are
/// soft-failed: the package produces no finding and the run continues.
///
/// Whether a finding is a warning or fails the run is decided by the caller;
/// this use case only reports findings.
///
/// # Type Parameters
/// * `RR` - `ReleaseRepository` implementation
pub struct CheckFreshReleasesUseCase<RR: ReleaseRepository> {
    release_repository: RR,
}

impl<RR: ReleaseRepository> CheckFreshReleasesUseCase<RR> {
    /// Creates a new `CheckFreshReleasesUseCase` with the given repository.
    pub fn new(release_repository: RR) -> Self {
        Self { release_repository }
    }

    /// Fetches upload times for all PyPI-sourced packages in parallel with a
    /// progress bar, and returns a report of versions published within the
    /// threshold.
    ///
    /// `source_map` classifies each package's origin; non-PyPI packages are
    /// never sent to the repository. `direct_names` holds the names of the
    /// project's direct dependencies and decides each finding's `is_direct`.
    /// `now` is the reference time the elapsed time is measured against.
    /// A version is fresh when less than
    /// `threshold_days` full days have passed since its upload; a version
    /// exactly `threshold_days` old is not.
    pub async fn check_with_progress(
        &self,
        packages: Vec<Package>,
        source_map: &PackageSourceMap,
        direct_names: &HashSet<&str>,
        now: DateTime<Utc>,
        threshold_days: u64,
    ) -> Result<FreshReleaseReport> {
        let pypi_packages: Vec<Package> = packages
            .into_iter()
            .filter(|p| is_pypi_sourced(source_map, p.name()))
            .collect();

        let fetched = self.fetch_all(pypi_packages).await;
        Ok(Self::build_report(
            fetched,
            direct_names,
            now,
            threshold_days,
        ))
    }

    async fn fetch_all(&self, packages: Vec<Package>) -> Vec<FetchOutcome> {
        let total = packages.len();
        // i18n-ok: internal progress bar label
        let progress = ProgressBarHandle::spawn(total, "Checking release dates...");
        let progress_current = progress.counter();

        let fetched: Vec<FetchOutcome> = stream::iter(packages)
            .map(|package| {
                let cur = progress_current.clone();
                async move {
                    let result = self
                        .release_repository
                        .latest_upload_time(package.name(), package.version())
                        .await
                        .map_err(|e| e.to_string());
                    cur.fetch_add(1, Ordering::Relaxed);
                    (package, result)
                }
            })
            .buffer_unordered(MAX_CONCURRENT)
            .collect()
            .await;

        progress.finish();
        fetched
    }

    fn build_report(
        fetched: Vec<FetchOutcome>,
        direct_names: &HashSet<&str>,
        now: DateTime<Utc>,
        threshold_days: u64,
    ) -> FreshReleaseReport {
        // Thresholds too large for chrono can never be exceeded by a real upload time.
        let threshold = i64::try_from(threshold_days)
            .ok()
            .and_then(Duration::try_days);

        let mut findings: Vec<FreshReleaseView> = fetched
            .into_iter()
            .filter_map(|(package, result)| {
                let upload_time = result.ok()??;
                let elapsed = now.signed_duration_since(upload_time);
                if threshold.is_some_and(|t| elapsed >= t) {
                    return None;
                }
                Some(FreshReleaseView {
                    name: package.name().to_string(),
                    version: package.version().to_string(),
                    is_direct: direct_names.contains(package.name()),
                    upload_time,
                    days_since_release: u64::try_from(elapsed.num_days()).unwrap_or(0),
                })
            })
            .collect();

        findings.sort_by(|a, b| {
            a.days_since_release
                .cmp(&b.days_since_release)
                .then_with(|| a.name.cmp(&b.name))
        });

        FreshReleaseReport {
            findings,
            threshold_days,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::outbound::PackageSourceKind;
    use crate::sbom_generation::domain::advisory::ReleaseStatus;
    use async_trait::async_trait;
    use chrono::TimeZone;
    use std::collections::HashMap;
    use std::sync::Arc;

    type Response = std::result::Result<Option<DateTime<Utc>>, String>;

    #[derive(Clone, Default)]
    struct MockReleaseRepository {
        responses: Arc<HashMap<String, Response>>,
    }

    impl MockReleaseRepository {
        fn with_responses(pairs: impl IntoIterator<Item = (&'static str, Response)>) -> Self {
            Self {
                responses: Arc::new(
                    pairs
                        .into_iter()
                        .map(|(name, r)| (name.to_string(), r))
                        .collect(),
                ),
            }
        }
    }

    #[async_trait]
    impl ReleaseRepository for MockReleaseRepository {
        async fn release_status(&self, _: &str, _: &str) -> Result<ReleaseStatus> {
            unreachable!("CheckFreshReleasesUseCase never queries release status")
        }

        async fn latest_upload_time(
            &self,
            package_name: &str,
            _version: &str,
        ) -> Result<Option<DateTime<Utc>>> {
            match self.responses.get(package_name) {
                Some(Ok(time)) => Ok(*time),
                Some(Err(msg)) => Err(anyhow::anyhow!("{}", msg)),
                None => panic!("unexpected lookup for {package_name}"),
            }
        }
    }

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 19, 12, 0, 0).unwrap()
    }

    fn ago(duration: Duration) -> Response {
        Ok(Some(now() - duration))
    }

    fn pkg(name: &str, version: &str) -> Package {
        Package::new(name.to_string(), version.to_string()).unwrap()
    }

    async fn run(
        repo: MockReleaseRepository,
        packages: Vec<Package>,
        threshold_days: u64,
    ) -> FreshReleaseReport {
        CheckFreshReleasesUseCase::new(repo)
            .check_with_progress(
                packages,
                &PackageSourceMap::new(),
                &HashSet::new(),
                now(),
                threshold_days,
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn test_release_within_threshold_is_reported() {
        let upload = now() - Duration::days(2) - Duration::hours(5);
        let repo = MockReleaseRepository::with_responses([("requests", Ok(Some(upload)))]);
        let report = run(repo, vec![pkg("requests", "2.32.0")], 7).await;

        assert_eq!(report.total_count(), 1);
        let finding = &report.findings[0];
        assert_eq!(finding.name, "requests");
        assert_eq!(finding.version, "2.32.0");
        assert_eq!(finding.upload_time, upload);
        assert_eq!(finding.days_since_release, 2);
    }

    #[tokio::test]
    async fn test_release_exactly_at_threshold_is_not_reported() {
        let repo = MockReleaseRepository::with_responses([("requests", ago(Duration::days(7)))]);
        let report = run(repo, vec![pkg("requests", "2.32.0")], 7).await;
        assert!(report.is_empty());
    }

    #[tokio::test]
    async fn test_release_just_inside_threshold_is_reported() {
        let repo = MockReleaseRepository::with_responses([(
            "requests",
            ago(Duration::days(7) - Duration::seconds(1)),
        )]);
        let report = run(repo, vec![pkg("requests", "2.32.0")], 7).await;
        assert_eq!(report.total_count(), 1);
        assert_eq!(report.findings[0].days_since_release, 6);
    }

    #[tokio::test]
    async fn test_release_older_than_threshold_is_not_reported() {
        let repo = MockReleaseRepository::with_responses([("requests", ago(Duration::days(30)))]);
        let report = run(repo, vec![pkg("requests", "2.32.0")], 7).await;
        assert!(report.is_empty());
    }

    #[tokio::test]
    async fn test_unknown_upload_time_is_not_reported() {
        let repo = MockReleaseRepository::with_responses([
            ("unknown", Ok(None)),
            ("fresh", ago(Duration::hours(1))),
        ]);
        let report = run(
            repo,
            vec![pkg("unknown", "1.0.0"), pkg("fresh", "1.0.0")],
            7,
        )
        .await;
        assert_eq!(report.total_count(), 1);
        assert_eq!(report.findings[0].name, "fresh");
    }

    #[tokio::test]
    async fn test_fetch_error_is_soft_failed() {
        let repo = MockReleaseRepository::with_responses([
            ("broken", Err("network error".to_string())),
            ("fresh", ago(Duration::hours(1))),
        ]);
        let report = run(repo, vec![pkg("broken", "1.0.0"), pkg("fresh", "1.0.0")], 7).await;
        assert_eq!(report.total_count(), 1);
        assert_eq!(report.findings[0].name, "fresh");
    }

    #[tokio::test]
    async fn test_future_upload_time_counts_as_zero_days() {
        let repo = MockReleaseRepository::with_responses([(
            "skewed",
            Ok(Some(now() + Duration::hours(3))),
        )]);
        let report = run(repo, vec![pkg("skewed", "1.0.0")], 7).await;
        assert_eq!(report.total_count(), 1);
        assert_eq!(report.findings[0].days_since_release, 0);
    }

    #[tokio::test]
    async fn test_zero_threshold_reports_nothing() {
        let repo = MockReleaseRepository::with_responses([("fresh", ago(Duration::minutes(1)))]);
        let report = run(repo, vec![pkg("fresh", "1.0.0")], 0).await;
        assert!(report.is_empty());
        assert_eq!(report.threshold_days, 0);
    }

    #[tokio::test]
    async fn test_huge_threshold_reports_every_known_upload() {
        let repo = MockReleaseRepository::with_responses([("old", ago(Duration::days(3650)))]);
        let report = run(repo, vec![pkg("old", "1.0.0")], u64::MAX).await;
        assert_eq!(report.total_count(), 1);
        assert_eq!(report.threshold_days, u64::MAX);
    }

    #[tokio::test]
    async fn test_sorted_freshest_first_then_by_name() {
        let repo = MockReleaseRepository::with_responses([
            ("zzz", ago(Duration::hours(2))),
            ("older", ago(Duration::days(3))),
            ("aaa", ago(Duration::hours(20))),
        ]);
        let packages = vec![
            pkg("zzz", "1.0.0"),
            pkg("older", "1.0.0"),
            pkg("aaa", "1.0.0"),
        ];
        let report = run(repo, packages, 7).await;
        let names: Vec<&str> = report.findings.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, vec!["aaa", "zzz", "older"]);
    }

    #[tokio::test]
    async fn test_threshold_is_carried_into_report() {
        let repo = MockReleaseRepository::with_responses([]);
        let report = run(repo, vec![], 3).await;
        assert!(report.is_empty());
        assert_eq!(report.threshold_days, 3);
    }

    #[tokio::test]
    async fn test_non_pypi_packages_never_looked_up() {
        // The mock panics on any lookup it has no response for.
        let repo = MockReleaseRepository::with_responses([("pypi-pkg", ago(Duration::hours(1)))]);
        let mut source_map = PackageSourceMap::new();
        source_map.insert(
            "git-pkg".to_string(),
            PackageSourceKind::Git("https://github.com/x/y".to_string()),
        );
        source_map.insert(
            "private-pkg".to_string(),
            PackageSourceKind::PrivateRegistry("https://private.index/".to_string()),
        );
        source_map.insert("pypi-pkg".to_string(), PackageSourceKind::PyPi);
        let packages = vec![
            pkg("git-pkg", "1.0.0"),
            pkg("private-pkg", "1.0.0"),
            pkg("pypi-pkg", "1.0.0"),
        ];
        let report = CheckFreshReleasesUseCase::new(repo)
            .check_with_progress(packages, &source_map, &HashSet::new(), now(), 7)
            .await
            .unwrap();
        assert_eq!(report.total_count(), 1);
        assert_eq!(report.findings[0].name, "pypi-pkg");
    }

    #[tokio::test]
    async fn test_is_direct_set_from_direct_names() {
        let repo = MockReleaseRepository::with_responses([
            ("direct-pkg", ago(Duration::hours(1))),
            ("transitive-pkg", ago(Duration::hours(2))),
        ]);
        let direct_names: HashSet<&str> = ["direct-pkg"].into_iter().collect();
        let report = CheckFreshReleasesUseCase::new(repo)
            .check_with_progress(
                vec![pkg("direct-pkg", "1.0.0"), pkg("transitive-pkg", "1.0.0")],
                &PackageSourceMap::new(),
                &direct_names,
                now(),
                7,
            )
            .await
            .unwrap();
        assert_eq!(report.total_count(), 2);
        assert_eq!(report.findings[0].name, "direct-pkg");
        assert!(report.findings[0].is_direct);
        assert_eq!(report.findings[1].name, "transitive-pkg");
        assert!(!report.findings[1].is_direct);
    }
}
