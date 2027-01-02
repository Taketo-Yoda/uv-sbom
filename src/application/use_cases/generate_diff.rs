use crate::application::dto::{DiffRequest, DiffResult};
use crate::application::read_models::cve_delta_view::{CveDeltaEntry, CveDeltaView};
use crate::application::read_models::vulnerability_view::SeverityView;
use crate::application::use_cases::CheckVulnerabilitiesUseCase;
use crate::i18n::{Locale, Messages};
use crate::ports::outbound::lockfile_reader::{is_pypi_sourced, PackageSourceMap};
use crate::ports::outbound::{
    DiffLockfileReader, DiffSource, LockfileReader, VulnerabilityRepository,
};
use crate::sbom_generation::domain::services::{DependencyDiffAnalyzer, ThresholdConfig};
use crate::sbom_generation::domain::vulnerability::{PackageVulnerabilities, Vulnerability};
use crate::sbom_generation::domain::Package;
use crate::shared::Result;
use std::collections::{HashMap, HashSet};

/// Orchestrates dependency diff generation between two lockfile snapshots.
///
/// `LR` reads the current `uv.lock`, `DLR` reads the base lockfile (git ref or
/// file path), and `VR` fetches OSV vulnerability data. `VR` defaults to `()`
/// (the Null Object implementation) when CVE checking is not needed.
/// `VR` must be `Clone` because `compute_cve_delta` creates two
/// `CheckVulnerabilitiesUseCase` instances (one for base, one for current).
pub struct GenerateDiffUseCase<LR, DLR, VR = ()>
where
    LR: LockfileReader,
    DLR: DiffLockfileReader,
    VR: VulnerabilityRepository + Clone,
{
    lockfile_reader: LR,
    diff_reader: DLR,
    vulnerability_repository: Option<VR>,
    locale: Locale,
}

impl<LR, DLR, VR> GenerateDiffUseCase<LR, DLR, VR>
where
    LR: LockfileReader,
    DLR: DiffLockfileReader,
    VR: VulnerabilityRepository + Clone,
{
    /// Creates a new [`GenerateDiffUseCase`] with the given readers, optional vulnerability repository, and locale.
    pub fn new(
        lockfile_reader: LR,
        diff_reader: DLR,
        vulnerability_repository: Option<VR>,
        locale: Locale,
    ) -> Self {
        Self {
            lockfile_reader,
            diff_reader,
            vulnerability_repository,
            locale,
        }
    }

    /// Execute the diff use case.
    ///
    /// Reads the current `uv.lock` via `lockfile_reader`, reads the base packages
    /// via `diff_reader`, and returns a `DiffResult` with `diff.base_ref` set to
    /// the string representation of the source. Non-UTF-8 path bytes are replaced
    /// with U+FFFD (display use only — the string is never round-tripped to the FS).
    ///
    /// When `request.check_cve` is true and a `VulnerabilityRepository` was supplied,
    /// runs OSV checks on both the base and current package sets and populates
    /// `cve_delta` with newly introduced and resolved CVEs. When `check_cve` is false
    /// or no repository was supplied, `cve_delta` is `None`.
    pub async fn execute(&self, request: DiffRequest) -> Result<DiffResult> {
        let (current, _deps) = self
            .lockfile_reader
            .read_and_parse_lockfile(&request.project_path)?;

        let base = self
            .diff_reader
            .read_base_packages(&request.source, &request.project_path)?;

        let mut diff = DependencyDiffAnalyzer::analyze(&base, &current);

        diff.base_ref = match &request.source {
            DiffSource::GitRef(r) => r.clone(),
            DiffSource::FilePath(p) => p.to_string_lossy().into_owned(),
        };

        let threshold = match (request.severity_threshold, request.cvss_threshold) {
            (Some(sev), None) => ThresholdConfig::Severity(sev),
            (None, Some(cvss)) => ThresholdConfig::Cvss(cvss),
            // Both None (no threshold) or unreachable (clap group prevents both being set)
            _ => ThresholdConfig::None,
        };

        let cve_delta = if request.check_cve {
            match &self.vulnerability_repository {
                Some(repo) => {
                    // Non-PyPI packages (git, URL, path, private registry) must not be
                    // sent to OSV: it leaks internal names and risks name-collision
                    // false positives. The diff itself above still lists them.
                    let current_sources = self
                        .lockfile_reader
                        .read_and_parse_package_sources(&request.project_path)?;
                    let base_sources = self
                        .diff_reader
                        .read_base_package_sources(&request.source, &request.project_path)?;
                    let base_queryable = retain_pypi_sourced(&base, &base_sources);
                    let current_queryable = retain_pypi_sourced(&current, &current_sources);
                    Some(
                        compute_cve_delta(
                            repo,
                            &base_queryable,
                            &current_queryable,
                            &threshold,
                            self.locale,
                        )
                        .await?,
                    )
                }
                None => None,
            }
        } else {
            None
        };

        Ok(DiffResult { diff, cve_delta })
    }
}

/// Keeps only packages sourced from PyPI or absent from `sources`.
fn retain_pypi_sourced(packages: &[Package], sources: &PackageSourceMap) -> Vec<Package> {
    packages
        .iter()
        .filter(|p| is_pypi_sourced(sources, p.name()))
        .cloned()
        .collect()
}

/// Fetches OSV vulnerability data for `base` and `current` package sets sequentially
/// using `CheckVulnerabilitiesUseCase::check_with_progress`, which displays an indicatif
/// spinner/progress bar identical to SBOM mode. Sequential fetching is intentional:
/// OSV API rate limits make parallel calls counter-productive, and it simplifies mock
/// ordering in tests.
///
/// Both base and current maps are filtered by `threshold` before the set difference
/// is computed, so below-threshold CVEs never appear in either `new` or `resolved`.
/// The difference is taken against the other side's unfiltered keys: a finding
/// present in both snapshots is unchanged, even if its details could be fetched
/// for only one of them and it is below the threshold there.
async fn compute_cve_delta<VR: VulnerabilityRepository + Clone>(
    repo: &VR,
    base: &[Package],
    current: &[Package],
    threshold: &ThresholdConfig,
    locale: Locale,
) -> Result<CveDeltaView> {
    let msgs = Messages::for_locale(locale);

    eprintln!("{}", msgs.progress_diff_checking_base);
    let base_use_case = CheckVulnerabilitiesUseCase::new(repo.clone());
    let base_vulns = base_use_case.check_with_progress(base.to_vec()).await?;
    eprintln!();

    eprintln!("{}", msgs.progress_diff_checking_current);
    let current_use_case = CheckVulnerabilitiesUseCase::new(repo.clone());
    let current_vulns = current_use_case
        .check_with_progress(current.to_vec())
        .await?;
    eprintln!();

    let base_map = flatten_to_entries(&base_vulns, threshold);
    let current_map = flatten_to_entries(&current_vulns, threshold);

    let new = entries_absent_from(current_map, &finding_keys(&base_vulns));
    let resolved = entries_absent_from(base_map, &finding_keys(&current_vulns));

    Ok(CveDeltaView { new, resolved })
}

/// Identity of a finding: `(package_name, version, cve_id)`.
type FindingKey = (String, String, String);

fn finding_key(pkg_vulns: &PackageVulnerabilities, vuln: &Vulnerability) -> FindingKey {
    (
        pkg_vulns.package_name().to_string(),
        pkg_vulns.current_version().to_string(),
        vuln.id().to_string(),
    )
}

/// Keys of every finding, regardless of threshold.
fn finding_keys(pkg_vulns: &[PackageVulnerabilities]) -> HashSet<FindingKey> {
    pkg_vulns
        .iter()
        .flat_map(|pv| pv.vulnerabilities().iter().map(|v| finding_key(pv, v)))
        .collect()
}

/// Entries whose key is not in `other_side`.
fn entries_absent_from(
    entries: HashMap<FindingKey, CveDeltaEntry>,
    other_side: &HashSet<FindingKey>,
) -> Vec<CveDeltaEntry> {
    entries
        .into_iter()
        .filter(|(key, _)| !other_side.contains(key))
        .map(|(_, entry)| entry)
        .collect()
}

/// Converts a flat list of `PackageVulnerabilities` into a map keyed by
/// [`FindingKey`], filtered by `threshold`.
///
/// Filtering happens here, at the `Vulnerability` level, because `CveDeltaEntry`
/// does not store the raw CVSS score — filtering after entry construction would
/// be unable to apply CVSS-based thresholds.
fn flatten_to_entries(
    pkg_vulns: &[PackageVulnerabilities],
    threshold: &ThresholdConfig,
) -> HashMap<FindingKey, CveDeltaEntry> {
    let mut map = HashMap::new();
    for pv in pkg_vulns {
        for vuln in pv.vulnerabilities() {
            if !threshold.is_above_threshold(vuln) {
                continue;
            }
            let key = finding_key(pv, vuln);
            let entry = CveDeltaEntry::new(
                pv.package_name().to_string(),
                pv.current_version().to_string(),
                vuln.id().to_string(),
                Some(SeverityView::from(vuln.severity())),
                vuln.summary().unwrap_or("").to_string(),
            );
            map.insert(key, entry);
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::use_cases::test_doubles::PairedMockVulnerabilityRepository;
    use crate::i18n::Locale;
    use crate::ports::outbound::lockfile_reader::{
        GroupRoots, LockfileParseResult, PackageSourceKind,
    };
    use crate::sbom_generation::domain::dependency_diff::ChangeType;
    use crate::sbom_generation::domain::vulnerability::Severity;
    use crate::sbom_generation::domain::Package;
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};

    fn pkg(name: &str, version: &str) -> Package {
        Package::new(name.to_string(), version.to_string()).unwrap()
    }

    fn make_vuln(id: &str, severity: Severity) -> Vulnerability {
        Vulnerability::new(id.to_string(), None, severity, None, None, vec![]).unwrap()
    }

    fn make_pkg_vulns(
        name: &str,
        version: &str,
        vulns: Vec<Vulnerability>,
    ) -> PackageVulnerabilities {
        PackageVulnerabilities::new(name.to_string(), version.to_string(), vulns)
    }

    struct StubLockfileReader {
        packages: Vec<Package>,
        sources: PackageSourceMap,
    }

    impl LockfileReader for StubLockfileReader {
        fn read_lockfile(&self, _project_path: &Path) -> Result<String> {
            Ok(String::new())
        }

        fn read_and_parse_lockfile(&self, _project_path: &Path) -> Result<LockfileParseResult> {
            Ok((self.packages.clone(), HashMap::new()))
        }

        fn read_and_parse_lockfile_for_member(
            &self,
            _project_path: &Path,
            _member_name: &str,
        ) -> Result<LockfileParseResult> {
            Ok((self.packages.clone(), HashMap::new()))
        }

        fn read_and_parse_group_roots(&self, _project_path: &Path) -> Result<GroupRoots> {
            Ok(HashMap::new())
        }

        fn read_and_parse_group_roots_for_member(
            &self,
            _project_path: &Path,
            _member_name: &str,
        ) -> Result<GroupRoots> {
            Ok(HashMap::new())
        }

        fn read_and_parse_virtual_root_group_roots(
            &self,
            _project_path: &Path,
        ) -> Result<GroupRoots> {
            Ok(HashMap::new())
        }

        fn read_and_parse_package_sources(&self, _project_path: &Path) -> Result<PackageSourceMap> {
            Ok(self.sources.clone())
        }
    }

    struct StubDiffLockfileReader {
        packages: Vec<Package>,
        sources: PackageSourceMap,
    }

    impl DiffLockfileReader for StubDiffLockfileReader {
        fn read_base_packages(
            &self,
            _source: &DiffSource,
            _project_path: &Path,
        ) -> Result<Vec<Package>> {
            Ok(self.packages.clone())
        }

        fn read_base_package_sources(
            &self,
            _source: &DiffSource,
            _project_path: &Path,
        ) -> Result<PackageSourceMap> {
            Ok(self.sources.clone())
        }
    }

    fn make_use_case(
        current: Vec<Package>,
        base: Vec<Package>,
    ) -> GenerateDiffUseCase<StubLockfileReader, StubDiffLockfileReader, ()> {
        GenerateDiffUseCase::new(
            StubLockfileReader {
                packages: current,
                sources: HashMap::new(),
            },
            StubDiffLockfileReader {
                packages: base,
                sources: HashMap::new(),
            },
            None,
            Locale::En,
        )
    }

    fn make_use_case_with_vuln_repo(
        current: Vec<Package>,
        base: Vec<Package>,
        repo: PairedMockVulnerabilityRepository,
    ) -> GenerateDiffUseCase<
        StubLockfileReader,
        StubDiffLockfileReader,
        PairedMockVulnerabilityRepository,
    > {
        GenerateDiffUseCase::new(
            StubLockfileReader {
                packages: current,
                sources: HashMap::new(),
            },
            StubDiffLockfileReader {
                packages: base,
                sources: HashMap::new(),
            },
            Some(repo),
            Locale::En,
        )
    }

    fn git_ref_request(ref_name: &str) -> DiffRequest {
        DiffRequest {
            source: DiffSource::GitRef(ref_name.to_string()),
            project_path: PathBuf::from("/project"),
            check_cve: false,
            severity_threshold: None,
            cvss_threshold: None,
        }
    }

    fn git_ref_request_with_cve(ref_name: &str) -> DiffRequest {
        DiffRequest {
            source: DiffSource::GitRef(ref_name.to_string()),
            project_path: PathBuf::from("/project"),
            check_cve: true,
            severity_threshold: None,
            cvss_threshold: None,
        }
    }

    #[tokio::test]
    async fn test_execute_detects_added_package() {
        let uc = make_use_case(vec![pkg("requests", "2.31.0")], vec![]);
        let result = uc.execute(git_ref_request("main")).await.unwrap();
        assert_eq!(result.diff.changes.len(), 1);
        assert_eq!(result.diff.changes[0].change_type, ChangeType::Added);
        assert_eq!(result.diff.changes[0].package_name, "requests");
        assert_eq!(result.diff.summary.added, 1);
    }

    #[tokio::test]
    async fn test_execute_detects_removed_package() {
        let uc = make_use_case(vec![], vec![pkg("requests", "2.31.0")]);
        let result = uc.execute(git_ref_request("main")).await.unwrap();
        assert_eq!(result.diff.changes.len(), 1);
        assert_eq!(result.diff.changes[0].change_type, ChangeType::Removed);
        assert_eq!(result.diff.summary.removed, 1);
    }

    #[tokio::test]
    async fn test_execute_detects_updated_package() {
        let uc = make_use_case(
            vec![pkg("urllib3", "2.0.7")],
            vec![pkg("urllib3", "1.26.5")],
        );
        let result = uc.execute(git_ref_request("main")).await.unwrap();
        assert_eq!(result.diff.changes.len(), 1);
        assert_eq!(result.diff.changes[0].change_type, ChangeType::Updated);
        assert_eq!(
            result.diff.changes[0].old_version,
            Some("1.26.5".to_string())
        );
        assert_eq!(
            result.diff.changes[0].new_version,
            Some("2.0.7".to_string())
        );
        assert_eq!(result.diff.summary.updated, 1);
    }

    #[tokio::test]
    async fn test_execute_mixed_changes() {
        let base = vec![pkg("a", "1.0"), pkg("b", "1.0"), pkg("c", "1.0")];
        let current = vec![pkg("a", "1.0"), pkg("b", "2.0"), pkg("d", "1.0")];
        let uc = make_use_case(current, base);
        let result = uc.execute(git_ref_request("main")).await.unwrap();
        assert_eq!(result.diff.summary.added, 1);
        assert_eq!(result.diff.summary.updated, 1);
        assert_eq!(result.diff.summary.removed, 1);
        assert_eq!(result.diff.summary.unchanged, 1);
    }

    #[tokio::test]
    async fn test_execute_base_ref_uses_git_ref_string() {
        let uc = make_use_case(vec![], vec![]);
        let result = uc.execute(git_ref_request("main")).await.unwrap();
        assert_eq!(result.diff.base_ref, "main");
    }

    #[tokio::test]
    async fn test_execute_base_ref_uses_file_path_string() {
        let uc = make_use_case(vec![], vec![]);
        let req = DiffRequest {
            source: DiffSource::FilePath(PathBuf::from("/tmp/uv.lock")),
            project_path: PathBuf::from("/project"),
            check_cve: false,
            severity_threshold: None,
            cvss_threshold: None,
        };
        let result = uc.execute(req).await.unwrap();
        assert_eq!(result.diff.base_ref, "/tmp/uv.lock");
    }

    #[tokio::test]
    async fn test_execute_check_cve_false_skips_osv_and_cve_delta_is_none() {
        let uc = make_use_case(vec![pkg("a", "1.0")], vec![pkg("a", "2.0")]);
        let result = uc.execute(git_ref_request("main")).await.unwrap();
        assert!(result.cve_delta.is_none());
    }

    #[tokio::test]
    async fn test_execute_check_cve_true_no_repo_returns_none() {
        let uc = make_use_case(vec![pkg("a", "1.0")], vec![]);
        let result = uc.execute(git_ref_request_with_cve("main")).await.unwrap();
        assert!(result.cve_delta.is_none());
    }

    #[tokio::test]
    async fn test_execute_cve_delta_new_cve_appears_in_current() {
        let repo = PairedMockVulnerabilityRepository::new(
            vec![],
            vec![make_pkg_vulns(
                "requests",
                "2.31.0",
                vec![make_vuln("CVE-2024-1234", Severity::High)],
            )],
        );
        let uc = make_use_case_with_vuln_repo(
            vec![pkg("requests", "2.31.0")],
            vec![pkg("requests", "2.30.0")],
            repo,
        );
        let result = uc.execute(git_ref_request_with_cve("main")).await.unwrap();
        let delta = result.cve_delta.unwrap();
        assert_eq!(delta.new.len(), 1);
        assert_eq!(delta.new[0].cve_id, "CVE-2024-1234");
        assert!(delta.resolved.is_empty());
    }

    #[tokio::test]
    async fn test_execute_cve_delta_resolved_cve_absent_in_current() {
        let repo = PairedMockVulnerabilityRepository::new(
            vec![make_pkg_vulns(
                "requests",
                "2.30.0",
                vec![make_vuln("CVE-2023-9999", Severity::Medium)],
            )],
            vec![],
        );
        let uc = make_use_case_with_vuln_repo(
            vec![pkg("requests", "2.31.0")],
            vec![pkg("requests", "2.30.0")],
            repo,
        );
        let result = uc.execute(git_ref_request_with_cve("main")).await.unwrap();
        let delta = result.cve_delta.unwrap();
        assert!(delta.new.is_empty());
        assert_eq!(delta.resolved.len(), 1);
        assert_eq!(delta.resolved[0].cve_id, "CVE-2023-9999");
    }

    #[tokio::test]
    async fn test_execute_cve_delta_no_change_produces_empty_lists() {
        let shared_vuln = make_pkg_vulns(
            "requests",
            "2.31.0",
            vec![make_vuln("CVE-2024-0001", Severity::Low)],
        );
        let repo =
            PairedMockVulnerabilityRepository::new(vec![shared_vuln.clone()], vec![shared_vuln]);
        let uc = make_use_case_with_vuln_repo(
            vec![pkg("requests", "2.31.0")],
            vec![pkg("requests", "2.31.0")],
            repo,
        );
        let result = uc.execute(git_ref_request_with_cve("main")).await.unwrap();
        let delta = result.cve_delta.unwrap();
        assert!(delta.new.is_empty());
        assert!(delta.resolved.is_empty());
    }

    #[tokio::test]
    async fn test_execute_cve_delta_same_cve_id_different_version_counts_separately() {
        let repo = PairedMockVulnerabilityRepository::new(
            vec![make_pkg_vulns(
                "requests",
                "2.30.0",
                vec![make_vuln("CVE-2024-0001", Severity::High)],
            )],
            vec![make_pkg_vulns(
                "requests",
                "2.31.0",
                vec![make_vuln("CVE-2024-0001", Severity::High)],
            )],
        );
        let uc = make_use_case_with_vuln_repo(
            vec![pkg("requests", "2.31.0")],
            vec![pkg("requests", "2.30.0")],
            repo,
        );
        let result = uc.execute(git_ref_request_with_cve("main")).await.unwrap();
        let delta = result.cve_delta.unwrap();
        // (requests, 2.30.0, CVE-2024-0001) resolved; (requests, 2.31.0, CVE-2024-0001) is new
        assert_eq!(delta.new.len(), 1);
        assert_eq!(delta.resolved.len(), 1);
        assert_eq!(delta.new[0].version, "2.31.0");
        assert_eq!(delta.resolved[0].version, "2.30.0");
    }

    fn git_ref_request_with_severity(ref_name: &str, severity: Severity) -> DiffRequest {
        DiffRequest {
            source: DiffSource::GitRef(ref_name.to_string()),
            project_path: PathBuf::from("/project"),
            check_cve: true,
            severity_threshold: Some(severity),
            cvss_threshold: None,
        }
    }

    fn git_ref_request_with_cvss(ref_name: &str, cvss: f32) -> DiffRequest {
        DiffRequest {
            source: DiffSource::GitRef(ref_name.to_string()),
            project_path: PathBuf::from("/project"),
            check_cve: true,
            severity_threshold: None,
            cvss_threshold: Some(cvss),
        }
    }

    fn make_vuln_with_cvss(id: &str, severity: Severity, cvss: f32) -> Vulnerability {
        use crate::sbom_generation::domain::vulnerability::CvssScore;
        Vulnerability::new(
            id.to_string(),
            Some(CvssScore::new(cvss).unwrap()),
            severity,
            None,
            None,
            vec![],
        )
        .unwrap()
    }

    #[tokio::test]
    async fn test_severity_threshold_filters_below_threshold_new_entries() {
        // base: empty; current: high + low CVE → only high should appear in new
        let repo = PairedMockVulnerabilityRepository::new(
            vec![],
            vec![make_pkg_vulns(
                "requests",
                "2.31.0",
                vec![
                    make_vuln("CVE-2024-HIGH", Severity::High),
                    make_vuln("CVE-2024-LOW", Severity::Low),
                ],
            )],
        );
        let uc = make_use_case_with_vuln_repo(vec![pkg("requests", "2.31.0")], vec![], repo);
        let result = uc
            .execute(git_ref_request_with_severity("main", Severity::High))
            .await
            .unwrap();
        let delta = result.cve_delta.unwrap();
        assert_eq!(delta.new.len(), 1);
        assert_eq!(delta.new[0].cve_id, "CVE-2024-HIGH");
        assert!(delta.resolved.is_empty());
    }

    #[tokio::test]
    async fn test_cvss_threshold_filters_below_threshold_new_entries() {
        // base: empty; current: 9.0 (above) + 3.0 (below) → only 9.0 appears
        let repo = PairedMockVulnerabilityRepository::new(
            vec![],
            vec![make_pkg_vulns(
                "requests",
                "2.31.0",
                vec![
                    make_vuln_with_cvss("CVE-2024-CRITICAL", Severity::Critical, 9.0),
                    make_vuln_with_cvss("CVE-2024-LOW", Severity::Low, 3.0),
                ],
            )],
        );
        let uc = make_use_case_with_vuln_repo(vec![pkg("requests", "2.31.0")], vec![], repo);
        let result = uc
            .execute(git_ref_request_with_cvss("main", 7.0))
            .await
            .unwrap();
        let delta = result.cve_delta.unwrap();
        assert_eq!(delta.new.len(), 1);
        assert_eq!(delta.new[0].cve_id, "CVE-2024-CRITICAL");
    }

    #[tokio::test]
    async fn test_cvss_threshold_excludes_cve_without_score() {
        // A CVE with no CVSS score should be excluded when a CVSS threshold is set
        let repo = PairedMockVulnerabilityRepository::new(
            vec![],
            vec![make_pkg_vulns(
                "requests",
                "2.31.0",
                vec![make_vuln("CVE-2024-UNSCORED", Severity::High)],
            )],
        );
        let uc = make_use_case_with_vuln_repo(vec![pkg("requests", "2.31.0")], vec![], repo);
        let result = uc
            .execute(git_ref_request_with_cvss("main", 7.0))
            .await
            .unwrap();
        let delta = result.cve_delta.unwrap();
        assert!(delta.new.is_empty());
    }

    #[tokio::test]
    async fn test_no_threshold_passes_all_entries() {
        // Without threshold, all CVEs should appear
        let repo = PairedMockVulnerabilityRepository::new(
            vec![],
            vec![make_pkg_vulns(
                "requests",
                "2.31.0",
                vec![
                    make_vuln("CVE-2024-CRITICAL", Severity::Critical),
                    make_vuln("CVE-2024-LOW", Severity::Low),
                ],
            )],
        );
        let uc = make_use_case_with_vuln_repo(vec![pkg("requests", "2.31.0")], vec![], repo);
        let result = uc.execute(git_ref_request_with_cve("main")).await.unwrap();
        let delta = result.cve_delta.unwrap();
        assert_eq!(delta.new.len(), 2);
    }

    #[tokio::test]
    async fn test_severity_threshold_filters_resolved_entries_symmetrically() {
        // Below-threshold CVEs in base should not appear in resolved either
        let repo = PairedMockVulnerabilityRepository::new(
            vec![make_pkg_vulns(
                "requests",
                "2.30.0",
                vec![
                    make_vuln("CVE-2023-HIGH", Severity::High),
                    make_vuln("CVE-2023-LOW", Severity::Low),
                ],
            )],
            vec![],
        );
        let uc = make_use_case_with_vuln_repo(vec![], vec![pkg("requests", "2.30.0")], repo);
        let result = uc
            .execute(git_ref_request_with_severity("main", Severity::High))
            .await
            .unwrap();
        let delta = result.cve_delta.unwrap();
        assert!(delta.new.is_empty());
        assert_eq!(delta.resolved.len(), 1);
        assert_eq!(delta.resolved[0].cve_id, "CVE-2023-HIGH");
    }

    /// Runs a `--severity-threshold high` diff of an unchanged `requests 2.31.0`
    /// with the given findings on each side.
    async fn delta_for_findings(
        base: Vec<Vulnerability>,
        current: Vec<Vulnerability>,
    ) -> CveDeltaView {
        let repo = PairedMockVulnerabilityRepository::new(
            vec![make_pkg_vulns("requests", "2.31.0", base)],
            vec![make_pkg_vulns("requests", "2.31.0", current)],
        );
        let packages = vec![pkg("requests", "2.31.0")];
        make_use_case_with_vuln_repo(packages.clone(), packages, repo)
            .execute(git_ref_request_with_severity("main", Severity::High))
            .await
            .unwrap()
            .cve_delta
            .unwrap()
    }

    fn without_details(id: &str) -> Vulnerability {
        Vulnerability::without_details(id.to_string()).unwrap()
    }

    #[tokio::test]
    async fn test_cve_delta_unevaluated_on_one_side_only_is_unchanged() {
        let low = || make_vuln("CVE-2024-0001", Severity::Low);

        let delta = delta_for_findings(vec![low()], vec![without_details("CVE-2024-0001")]).await;
        assert!(delta.new.is_empty());

        let delta = delta_for_findings(vec![without_details("CVE-2024-0001")], vec![low()]).await;
        assert!(delta.resolved.is_empty());
    }

    #[tokio::test]
    async fn test_cve_delta_new_unevaluated_finding_is_reported() {
        let delta = delta_for_findings(
            vec![],
            vec![
                without_details("CVE-2024-0001"),
                without_details("MAL-2024-0001"),
            ],
        )
        .await;
        assert_eq!(delta.new.len(), 2);
        assert_eq!(delta.unevaluated_new_count(), 1);
    }

    /// Records the package names of every `fetch_vulnerabilities` call.
    #[derive(Clone, Default)]
    struct RecordingVulnerabilityRepository {
        queried: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    }

    #[async_trait::async_trait]
    impl VulnerabilityRepository for RecordingVulnerabilityRepository {
        async fn fetch_vulnerabilities(
            &self,
            packages: Vec<Package>,
        ) -> Result<Vec<PackageVulnerabilities>> {
            self.queried
                .lock()
                .unwrap()
                .extend(packages.iter().map(|p| p.name().to_string()));
            Ok(vec![])
        }
    }

    #[tokio::test]
    async fn test_cve_delta_excludes_non_pypi_packages_from_both_snapshots() {
        let git = || PackageSourceKind::Git("https://example.com/r.git".to_string());
        let repo = RecordingVulnerabilityRepository::default();
        let uc = GenerateDiffUseCase::new(
            StubLockfileReader {
                packages: vec![pkg("requests", "2.31.0"), pkg("cur-git", "1.0")],
                sources: HashMap::from([
                    ("requests".to_string(), PackageSourceKind::PyPi),
                    ("cur-git".to_string(), git()),
                ]),
            },
            StubDiffLockfileReader {
                packages: vec![
                    pkg("requests", "2.30.0"),
                    pkg("base-priv", "1.0"),
                    pkg("no-source", "1.0"),
                ],
                sources: HashMap::from([
                    ("requests".to_string(), PackageSourceKind::PyPi),
                    (
                        "base-priv".to_string(),
                        PackageSourceKind::PrivateRegistry("https://priv.example".to_string()),
                    ),
                ]),
            },
            Some(repo.clone()),
            Locale::En,
        );

        let result = uc.execute(git_ref_request_with_cve("main")).await.unwrap();

        let mut queried = repo.queried.lock().unwrap().clone();
        queried.sort();
        assert_eq!(queried, vec!["no-source", "requests", "requests"]);
        // The dependency diff still lists the non-PyPI packages.
        let names: Vec<_> = result
            .diff
            .changes
            .iter()
            .map(|c| c.package_name.as_str())
            .collect();
        assert!(names.contains(&"cur-git"));
        assert!(names.contains(&"base-priv"));
    }
}
