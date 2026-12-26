use super::GenerateSbomUseCase;
use crate::application::dto::SbomRequest;
use crate::application::use_cases::project_scope;
use crate::i18n::Messages;
use crate::ports::outbound::{
    ExploitabilityRepository, LicenseRepository, LockfileReader, MaintenanceRepository,
    ProgressReporter, ProjectConfigReader, PythonCompatibilityRepository, ReleaseRepository,
    VulnerabilityRepository, YankedStatusRepository,
};
use crate::sbom_generation::domain::{DependencyGraph, Package, PackageName, UvLockSimulator};
use crate::sbom_generation::services::DependencyAnalyzer;
use crate::shared::Result;

/// Type alias for package list with dependency map
/// Used to simplify complex return types and satisfy clippy::type_complexity
pub(super) type PackagesWithDependencyMap =
    (Vec<Package>, std::collections::HashMap<String, Vec<String>>);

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
    /// Reads and parses the lockfile, reporting progress
    ///
    /// With `request.workspace_member` set, calls
    /// `read_and_parse_lockfile_for_member`, so the request — not the reader —
    /// selects member scope (#1011, as `apply_group_filter` does for group roots).
    /// Otherwise calls `read_and_parse_lockfile`.
    ///
    /// # Arguments
    /// * `request` - The SBOM request containing project path
    ///
    /// # Returns
    /// Tuple of (packages, dependency_map)
    pub(super) fn read_and_report_lockfile(
        &self,
        request: &SbomRequest,
    ) -> Result<PackagesWithDependencyMap> {
        let msgs = Messages::for_locale(self.locale);
        self.required.progress_reporter.report(&Messages::format(
            msgs.progress_loading_lockfile,
            &[&request.project_path.display().to_string()],
        ));

        let (packages, dependency_map) = match request.workspace_member.as_deref() {
            Some(member) => self
                .required
                .lockfile_reader
                .read_and_parse_lockfile_for_member(&request.project_path, member)?,
            None => self
                .required
                .lockfile_reader
                .read_and_parse_lockfile(&request.project_path)?,
        };

        self.required.progress_reporter.report(&Messages::format(
            msgs.progress_detected_packages,
            &[&packages.len().to_string()],
        ));

        Ok((packages, dependency_map))
    }

    /// Applies exclusion filters to packages
    ///
    /// Note: This method intentionally does NOT filter the dependency_map.
    /// The dependency_map is preserved to maintain correct dependency classification
    /// (direct vs transitive) even when the root project is excluded from the package list.
    /// See issue #206 for details.
    ///
    /// # Arguments
    /// * `packages` - Original packages from lockfile
    /// * `request` - The SBOM request containing exclusion patterns
    ///
    /// # Returns
    /// Filtered packages list
    ///
    /// # Errors
    /// Returns an error if all packages are excluded
    pub(super) fn apply_exclusion_filters(
        &self,
        packages: Vec<Package>,
        request: &SbomRequest,
    ) -> Result<Vec<Package>> {
        if request.exclude_patterns.is_empty() {
            return Ok(packages);
        }

        let msgs = Messages::for_locale(self.locale);
        let original_count = packages.len();
        let outcome = project_scope::filter_by_patterns(packages, &request.exclude_patterns)?;

        if outcome.excluded_count > 0 {
            self.required.progress_reporter.report(&Messages::format(
                msgs.progress_packages_excluded,
                &[&outcome.excluded_count.to_string()],
            ));
        }

        // Check if all packages were excluded
        if outcome.packages.is_empty() {
            anyhow::bail!(
                "{}",
                Messages::format(
                    msgs.error_all_packages_excluded,
                    &[&original_count.to_string()]
                )
            );
        }

        // Warn about unmatched patterns
        for pattern in outcome.unmatched_patterns {
            self.required
                .progress_reporter
                .report_error(&Messages::format(
                    msgs.warn_exclude_pattern_unmatched,
                    &[&pattern],
                ));
        }

        Ok(outcome.packages)
    }

    /// Applies group reachability filtering when `exclude_groups` is non-empty.
    ///
    /// Reads `[manifest.dependency-groups]` from the lockfile, then delegates to
    /// `GroupReachabilityAnalyzer::filter_excluded_groups` to remove packages that are
    /// exclusively reachable from the specified groups. With `request.workspace_member`
    /// set, uses the member variant, which keeps a root that one of the member's
    /// non-excluded groups also lists (#1001).
    ///
    /// `dependency_map` is intentionally NOT filtered — Step 3 relies on the full map
    /// to classify direct vs transitive dependencies (issue #206 invariant).
    pub(super) fn apply_group_filter(
        &self,
        packages: Vec<Package>,
        dependency_map: &std::collections::HashMap<String, Vec<String>>,
        request: &SbomRequest,
    ) -> Result<Vec<Package>> {
        if request.exclude_groups.is_empty() {
            return Ok(packages);
        }

        let original_count = packages.len();
        let filtered = match request.workspace_member.as_deref() {
            Some(member) => project_scope::filter_by_groups_for_member(
                &self.required.lockfile_reader,
                &request.project_path,
                member,
                packages,
                dependency_map,
                &request.exclude_groups,
            )?,
            None => project_scope::filter_by_groups(
                &self.required.lockfile_reader,
                &request.project_path,
                packages,
                dependency_map,
                &request.exclude_groups,
            )?,
        };

        let excluded_count = original_count - filtered.len();
        if excluded_count > 0 {
            let msgs = Messages::for_locale(self.locale);
            let group_names = request.exclude_groups.join(", ");
            self.required.progress_reporter.report(&Messages::format(
                msgs.progress_excluded_groups,
                &[&excluded_count.to_string(), &group_names],
            ));
        }

        Ok(filtered)
    }

    /// Analyzes dependencies if requested in the SBOM request
    ///
    /// # Arguments
    /// * `request` - The SBOM request
    /// * `dependency_map` - Map of package dependencies
    ///
    /// # Returns
    /// Optional DependencyGraph if analysis was requested
    ///
    /// # Errors
    /// Returns an error if the project name cannot be read, or if any package name
    /// in `dependency_map` fails `PackageName` validation.
    pub(super) fn analyze_dependencies_if_requested(
        &self,
        request: &SbomRequest,
        dependency_map: &std::collections::HashMap<String, Vec<String>>,
    ) -> Result<Option<DependencyGraph>> {
        if !request.include_dependency_info {
            return Ok(None);
        }

        let msgs = Messages::for_locale(self.locale);
        self.required
            .progress_reporter
            .report(msgs.progress_parsing_deps);

        // The adapter returns a typed ProjectConfigError rather than localized text;
        // `read_project_name_localized` localizes it where Messages is in scope.
        let project_name = project_scope::read_project_name_localized(
            &self.required.project_config_reader,
            &request.project_path,
            msgs,
        )?;
        let project_package_name = PackageName::new(project_name)?;

        let (graph, truncated_chains) =
            DependencyAnalyzer::analyze(&project_package_name, dependency_map)?;

        // Report any dependency chains that were truncated by the recursion-depth
        // guard. DependencyAnalyzer (domain layer) only returns this as data —
        // printing/localizing happens here, where Locale/Messages are in scope.
        for record in &truncated_chains {
            eprintln!(
                "{}",
                Messages::format(
                    msgs.warn_dependency_chain_truncated,
                    &[&record.max_depth.to_string(), &record.package_name],
                )
            );
        }

        self.required.progress_reporter.report(&Messages::format(
            msgs.progress_direct_deps,
            &[&graph.direct_dependency_count().to_string()],
        ));
        self.required.progress_reporter.report(&Messages::format(
            msgs.progress_transitive_deps,
            &[&graph.transitive_dependency_count().to_string()],
        ));

        Ok(Some(graph))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::use_cases::generate_sbom::tests::test_helpers::*;
    use crate::i18n::Locale;
    use crate::ports::outbound::GroupRoots;
    use std::collections::HashMap;

    mod tests_read_lockfile {
        use super::*;

        fn builder_with_both_reads() -> UseCaseBuilder {
            UseCaseBuilder::default()
                .with_lockfile(vec![pkg("root-only", "1.0.0")])
                .with_member_lockfile(vec![pkg("member-only", "2.0.0")], HashMap::new())
        }

        #[test]
        fn test_read_and_report_lockfile_member_request_reads_member_lockfile() {
            let use_case = builder_with_both_reads().build();
            let request = SbomRequest::builder()
                .project_path("/test/workspace/member")
                .workspace_member(Some("member".to_string()))
                .build()
                .unwrap();

            let (packages, _) = use_case.read_and_report_lockfile(&request).unwrap();

            let names: Vec<&str> = packages.iter().map(|p| p.name()).collect();
            assert_eq!(names, vec!["member-only"]);
        }

        #[test]
        fn test_read_and_report_lockfile_plain_request_reads_project_lockfile() {
            let use_case = builder_with_both_reads().build();

            let (packages, _) = use_case
                .read_and_report_lockfile(&default_request())
                .unwrap();

            let names: Vec<&str> = packages.iter().map(|p| p.name()).collect();
            assert_eq!(names, vec!["root-only"]);
        }
    }

    mod tests_exclusion {
        use super::*;

        #[test]
        fn test_apply_exclusion_filters_empty_patterns() {
            let use_case = UseCaseBuilder::default().build();
            let packages = vec![pkg("pkg1", "1.0.0"), pkg("pkg2", "2.0.0")];

            let filtered = use_case
                .apply_exclusion_filters(packages, &default_request())
                .unwrap();

            assert_eq!(filtered.len(), 2);
        }

        #[test]
        fn test_apply_exclusion_filters_with_patterns() {
            let use_case = UseCaseBuilder::default().build();
            let packages = vec![
                pkg("requests", "1.0.0"),
                pkg("urllib3", "2.0.0"),
                pkg("certifi", "3.0.0"),
            ];
            let request = SbomRequest::builder()
                .project_path("/test/project")
                .exclude_patterns(vec!["requests".to_string()])
                .build()
                .unwrap();

            let filtered = use_case
                .apply_exclusion_filters(packages, &request)
                .unwrap();

            assert_eq!(filtered.len(), 2);
            assert!(!filtered.iter().any(|p| p.name() == "requests"));
        }

        #[test]
        fn test_apply_exclusion_filters_all_excluded_error() {
            let use_case = UseCaseBuilder::default().build();
            let packages = vec![pkg("pkg1", "1.0.0")];
            let request = SbomRequest::builder()
                .project_path("/test/project")
                .exclude_patterns(vec!["pkg1".to_string()])
                .build()
                .unwrap();

            let result = use_case.apply_exclusion_filters(packages, &request);

            assert_eq!(
                result.unwrap_err().to_string(),
                "All 1 package(s) were excluded by the provided filters. The SBOM would be empty. Please adjust your exclusion patterns."
            );
        }

        #[test]
        fn test_apply_exclusion_filters_all_excluded_error_ja() {
            let use_case = UseCaseBuilder::default().with_locale(Locale::Ja).build();
            let packages = vec![pkg("pkg1", "1.0.0")];
            let request = SbomRequest::builder()
                .project_path("/test/project")
                .exclude_patterns(vec!["pkg1".to_string()])
                .build()
                .unwrap();

            let result = use_case.apply_exclusion_filters(packages, &request);

            assert_eq!(
                result.unwrap_err().to_string(),
                "指定されたフィルターにより 1 個のパッケージがすべて除外されました。SBOM が空になります。除外パターンを見直してください。"
            );
        }
    }

    mod tests_dependencies {
        use super::*;

        #[test]
        fn test_analyze_dependencies_disabled() {
            let use_case = UseCaseBuilder::default().build();
            let dependency_map: HashMap<String, Vec<String>> = HashMap::new();

            let result = use_case
                .analyze_dependencies_if_requested(&default_request(), &dependency_map)
                .unwrap();

            assert!(result.is_none());
        }

        #[test]
        fn test_analyze_dependencies_enabled() {
            let use_case = UseCaseBuilder::default()
                .with_project_name("myproject")
                .build();
            let request = SbomRequest::builder()
                .project_path("/test/project")
                .include_dependency_info(true)
                .build()
                .unwrap();
            let dependency_map = HashMap::from([
                ("myproject".to_string(), vec!["requests".to_string()]),
                ("requests".to_string(), vec![]),
            ]);

            let result = use_case
                .analyze_dependencies_if_requested(&request, &dependency_map)
                .unwrap();

            assert!(result.is_some());
            assert_eq!(result.unwrap().direct_dependency_count(), 1);
        }

        fn missing_pyproject_error(locale: Locale) -> String {
            let use_case = UseCaseBuilder::default()
                .with_missing_pyproject()
                .with_locale(locale)
                .build();
            let request = SbomRequest::builder()
                .project_path("/test/project")
                .include_dependency_info(true)
                .build()
                .unwrap();

            let err = use_case
                .analyze_dependencies_if_requested(&request, &HashMap::new())
                .unwrap_err();
            // No English cause should be chained under the localized message.
            assert_eq!(err.chain().count(), 1);
            err.to_string()
        }

        #[test]
        fn test_analyze_dependencies_missing_pyproject_en() {
            assert_eq!(
                missing_pyproject_error(Locale::En),
                "pyproject.toml not found in project directory"
            );
        }

        #[test]
        fn test_analyze_dependencies_missing_pyproject_ja() {
            assert_eq!(
                missing_pyproject_error(Locale::Ja),
                "プロジェクトディレクトリに pyproject.toml が見つかりません。"
            );
        }
    }

    mod tests_group_exclusion {
        use super::*;

        fn make_dep_graph(edges: &[(&str, &[&str])]) -> HashMap<String, Vec<String>> {
            let mut map: HashMap<String, Vec<String>> = HashMap::new();
            for &(parent, deps) in edges {
                let entry = map.entry(parent.to_string()).or_default();
                for &dep in deps {
                    entry.push(dep.to_string());
                }
                for &dep in deps {
                    map.entry(dep.to_string()).or_default();
                }
            }
            map
        }

        fn make_group_roots(groups: &[(&str, &[&str])]) -> GroupRoots {
            groups
                .iter()
                .map(|&(g, roots)| (g.to_string(), roots.iter().map(|s| s.to_string()).collect()))
                .collect()
        }

        #[tokio::test]
        async fn test_empty_exclude_groups_returns_all_packages() {
            let packages = vec![
                pkg("myapp", "1.0.0"),
                pkg("requests", "2.0.0"),
                pkg("pytest", "7.0.0"),
            ];
            let deps =
                make_dep_graph(&[("myapp", &["requests"]), ("requests", &[]), ("pytest", &[])]);
            let group_roots = make_group_roots(&[("dev", &["pytest"])]);

            let use_case = UseCaseBuilder::default()
                .with_lockfile_and_deps(packages, deps)
                .with_group_roots(group_roots)
                .build();

            let response = use_case.execute(default_request()).await.unwrap();

            assert_eq!(response.enriched_packages.len(), 3);
        }

        #[tokio::test]
        async fn test_dev_only_package_excluded_via_execute() {
            let packages = vec![
                pkg("myapp", "1.0.0"),
                pkg("requests", "2.0.0"),
                pkg("pytest", "7.0.0"),
                pkg("iniconfig", "2.0.0"),
            ];
            let deps = make_dep_graph(&[
                ("myapp", &["requests"]),
                ("requests", &[]),
                ("pytest", &["iniconfig"]),
                ("iniconfig", &[]),
            ]);
            let group_roots = make_group_roots(&[("dev", &["pytest"])]);

            let use_case = UseCaseBuilder::default()
                .with_lockfile_and_deps(packages, deps)
                .with_group_roots(group_roots)
                .build();

            let request = SbomRequest::builder()
                .project_path("/test/project")
                .exclude_groups(vec!["dev".to_string()])
                .build()
                .unwrap();

            let response = use_case.execute(request).await.unwrap();

            let names: Vec<&str> = response
                .enriched_packages
                .iter()
                .map(|ep| ep.package.name())
                .collect();
            assert!(!names.contains(&"pytest"), "dev root must be excluded");
            assert!(
                !names.contains(&"iniconfig"),
                "dev transitive must be excluded"
            );
            assert!(names.contains(&"requests"));
            assert!(names.contains(&"myapp"));
        }

        #[tokio::test]
        async fn test_shared_package_retained() {
            let packages = vec![
                pkg("myapp", "1.0.0"),
                pkg("requests", "2.0.0"),
                pkg("certifi", "2024.1.1"),
                pkg("pytest", "7.0.0"),
            ];
            let deps = make_dep_graph(&[
                ("myapp", &["requests"]),
                ("requests", &["certifi"]),
                ("pytest", &["certifi"]),
                ("certifi", &[]),
            ]);
            let group_roots = make_group_roots(&[("dev", &["pytest"])]);

            let use_case = UseCaseBuilder::default()
                .with_lockfile_and_deps(packages, deps)
                .with_group_roots(group_roots)
                .build();

            let request = SbomRequest::builder()
                .project_path("/test/project")
                .exclude_groups(vec!["dev".to_string()])
                .build()
                .unwrap();

            let response = use_case.execute(request).await.unwrap();

            let names: Vec<&str> = response
                .enriched_packages
                .iter()
                .map(|ep| ep.package.name())
                .collect();
            assert!(
                names.contains(&"certifi"),
                "shared package must be retained"
            );
            assert!(!names.contains(&"pytest"), "dev-only root must be excluded");
        }

        #[tokio::test]
        async fn test_unknown_group_name_is_ignored() {
            let packages = vec![pkg("myapp", "1.0.0"), pkg("requests", "2.0.0")];
            let deps = make_dep_graph(&[("myapp", &["requests"]), ("requests", &[])]);

            let use_case = UseCaseBuilder::default()
                .with_lockfile_and_deps(packages, deps)
                .with_group_roots(HashMap::new())
                .build();

            let request = SbomRequest::builder()
                .project_path("/test/project")
                .exclude_groups(vec!["nonexistent".to_string()])
                .build()
                .unwrap();

            let response = use_case.execute(request).await.unwrap();

            assert_eq!(response.enriched_packages.len(), 2);
        }
    }
}
