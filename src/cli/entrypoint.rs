use std::path::{Path, PathBuf};
use std::process;

use crate::adapters::outbound::console::StderrProgressReporter;
use crate::adapters::outbound::factories::{FormatterFactory, PresenterFactory, PresenterType};
use crate::adapters::outbound::filesystem::{
    determine_diff_source, BaselineFileRepository, FileSystemReader, GitLockfileReader,
};
use crate::adapters::outbound::formatters::{
    DiffJsonFormatter, DiffMarkdownFormatter, IncidentJsonFormatter, IncidentMarkdownFormatter,
};
use crate::adapters::outbound::network::{
    CachingPyPiLicenseRepository, EpssKevClient, OsvClient, PyPiCompatibilityClient,
    PyPiLicenseRepository, PyPiMaintenanceRepository, PyPiReleaseClient,
};
use crate::adapters::outbound::uv::{UvLockAdapter, UvWorkspaceReader};
use crate::application::dto::CheckResults;
use crate::application::dto::{
    DiffRequest, IncidentRequest, OutputFormat, SbomRequest, SbomResponse, WorkspaceIncidentRequest,
};
use crate::application::read_models::incident_report::IncidentVerdictView;
use crate::application::read_models::SbomReadModelBuilder;
use crate::application::use_cases::{
    GenerateDiffUseCase, GenerateSbomUseCase, OptionalPorts, RequiredPorts,
    RespondToIncidentUseCase,
};
use crate::cli::config_resolver::{load_config, merge_config, resolve_lang, MergedConfig};
use crate::cli::error_display::{render_config_error, render_error_chain};
use crate::cli::exclude_groups::resolve_exclude_groups;
use crate::cli::exit_code::scan_exit_code;
use crate::cli::incident::{
    incident_exit_code, parse_incident_target, resolve_incident_format, IncidentFormatError,
};
use crate::cli::locale::detect_locale;
use crate::cli::runner::{
    display_banner, resolve_suggest_fix, validate_project_path, warn_if_format_defaulted,
};
use crate::cli::sarif_location::resolve_lockfile_uri;
use crate::cli::workspace_summary::{
    render_uncovered_root_groups_warning, render_workspace_aggregate, EnabledChecks, MemberFindings,
};
use crate::cli::{try_parse_args_from, Args, DEFAULT_DEPENDENCY_TREE_DEPTH};
use crate::config;
use crate::i18n::{Locale, Messages};
use crate::ports::outbound::{
    BaselineRepository, DiffSource, GroupRoots, LockfileParseResult, LockfileReader,
    PackageSourceMap, ProjectConfigReader, WorkspaceMember, WorkspaceReader,
};
use crate::sbom_generation::domain::incident_target::IncidentTarget;
use crate::sbom_generation::domain::license_policy::{LicensePolicy, UnknownLicenseHandling};
use crate::sbom_generation::domain::CveIgnoreRule;
use crate::shared::error::ExitCode;
use crate::shared::Result;

/// A LockfileReader adapter that redirects every read to the workspace-root
/// uv.lock, for workspace mode.
///
/// It only redirects the path: each method delegates to the same method of the
/// inner reader with `workspace_root`. Member scope comes only from explicit
/// `read_and_parse_lockfile_for_member` and `read_and_parse_group_roots_for_member`
/// calls, which `GenerateSbomUseCase` selects from `SbomRequest.workspace_member`
/// (#1001, #1006, #1011). `run_workspace` must therefore pass the member name in
/// the request; without it, a member SBOM would cover the whole workspace. This
/// also keeps a revision-3 lockfile from applying another member's groups (#992).
struct MemberScopedLockfileReader {
    inner: FileSystemReader,
    workspace_root: PathBuf,
}

impl MemberScopedLockfileReader {
    fn new(workspace_root: PathBuf) -> Self {
        Self {
            inner: FileSystemReader::new(),
            workspace_root,
        }
    }
}

impl LockfileReader for MemberScopedLockfileReader {
    fn read_lockfile(&self, _project_path: &Path) -> Result<String> {
        self.inner.read_lockfile(&self.workspace_root)
    }

    fn read_and_parse_lockfile(&self, _project_path: &Path) -> Result<LockfileParseResult> {
        self.inner.read_and_parse_lockfile(&self.workspace_root)
    }

    fn read_and_parse_lockfile_for_member(
        &self,
        _project_path: &Path,
        member_name: &str,
    ) -> Result<LockfileParseResult> {
        self.inner
            .read_and_parse_lockfile_for_member(&self.workspace_root, member_name)
    }

    fn read_and_parse_group_roots(&self, _project_path: &Path) -> Result<GroupRoots> {
        self.inner.read_and_parse_group_roots(&self.workspace_root)
    }

    fn read_and_parse_group_roots_for_member(
        &self,
        _project_path: &Path,
        member_name: &str,
    ) -> Result<GroupRoots> {
        self.inner
            .read_and_parse_group_roots_for_member(&self.workspace_root, member_name)
    }

    fn read_and_parse_virtual_root_group_roots(&self, _project_path: &Path) -> Result<GroupRoots> {
        self.inner
            .read_and_parse_virtual_root_group_roots(&self.workspace_root)
    }

    fn read_and_parse_package_sources(&self, _project_path: &Path) -> Result<PackageSourceMap> {
        self.inner
            .read_and_parse_package_sources(&self.workspace_root)
    }
}

/// The fully-wired `GenerateSbomUseCase` type produced by [`build_use_case`].
///
/// Only the `LockfileReader` varies between call sites: normal mode uses
/// `FileSystemReader`, workspace mode uses `MemberScopedLockfileReader`.
type WiredSbomUseCase<LR> = GenerateSbomUseCase<
    LR,
    FileSystemReader,
    CachingPyPiLicenseRepository<PyPiLicenseRepository>,
    StderrProgressReporter,
    OsvClient,
    PyPiMaintenanceRepository,
    PyPiCompatibilityClient,
    UvLockAdapter,
    EpssKevClient,
    PyPiReleaseClient,
    PyPiReleaseClient,
>;

/// Builds a fully-wired `GenerateSbomUseCase` from the resolved config.
///
/// Only the `LockfileReader` differs between normal mode and workspace mode,
/// so it is injected by the caller; every other adapter is constructed here.
fn build_use_case<LR: LockfileReader>(
    lockfile_reader: LR,
    locale: Locale,
    merged: &MergedConfig,
) -> Result<WiredSbomUseCase<LR>> {
    let project_config_reader = FileSystemReader::new();
    let pypi_repository = PyPiLicenseRepository::new()?;
    let license_repository = CachingPyPiLicenseRepository::new(pypi_repository);
    let progress_reporter = StderrProgressReporter::new(locale);

    let vulnerability_repository = if merged.check_cve {
        Some(OsvClient::new(locale)?)
    } else {
        None
    };

    let maintenance_repository = if merged.check_abandoned {
        Some(PyPiMaintenanceRepository::new()?)
    } else {
        None
    };

    let compatibility_repository = if merged.target_python.is_some() {
        Some(PyPiCompatibilityClient::new()?)
    } else {
        None
    };

    // Upgrade simulator: unconditionally injected. `UvLockAdapter::new()` is
    // infallible and constructs a zero-sized struct with no I/O, so there is
    // nothing to gate on here (unlike the repositories above, which build real
    // HTTP clients). Whether it is actually used is decided later by
    // `SbomRequest::suggest_fix`, which is resolved by the caller after this
    // function returns.
    let uv_lock_simulator = Some(UvLockAdapter::new());

    let exploitability_repository = if merged.check_exploitability {
        Some(EpssKevClient::new(locale)?)
    } else {
        None
    };

    let yanked_repository = if merged.check_yanked {
        Some(PyPiReleaseClient::new()?)
    } else {
        None
    };

    let release_repository = if merged.check_fresh_releases {
        Some(PyPiReleaseClient::new()?)
    } else {
        None
    };

    Ok(GenerateSbomUseCase::new(
        RequiredPorts {
            lockfile_reader,
            project_config_reader,
            license_repository,
            progress_reporter,
        },
        OptionalPorts {
            vulnerability_repository,
            maintenance_repository,
            compatibility_repository,
            uv_lock_simulator,
            exploitability_repository,
            yanked_repository,
            release_repository,
        },
        locale,
    ))
}

/// Prints deprecation/no-effect warnings for CLI flags that don't apply given the
/// rest of the invocation (e.g. `--verify-links` combined with `--format json`).
///
/// Gates on the resolved `format` (`MergedConfig.format`) rather than the raw CLI
/// `args.format`, so a `format: markdown` set only via config file (no `--format`
/// flag) correctly suppresses these warnings (fixed in #822; previously gated on
/// `args.format`, which ignored the config file).
///
/// `check_license` must be the resolved `MergedConfig.check_license`, not the raw
/// CLI `args.check_license` (fixed in #828; previously gated on `args.check_license`,
/// which stays `false` when no `--check-license` flag is passed, even if the config
/// file enables it via `check_license: true`). `verify_links` stays sourced from the
/// raw CLI flag since `MergedConfig` has no config-file tier for it — `args.verify_links`
/// is already the fully resolved value.
fn print_startup_warnings(
    check_license: bool,
    verify_links: bool,
    format: OutputFormat,
    msgs: &Messages,
) {
    if check_license && format == OutputFormat::Json {
        eprintln!("{}", msgs.warn_check_license_no_effect);
        eprintln!("{}", msgs.warn_check_license_json_detail);
        eprintln!("{}", msgs.warn_check_license_json_hint);
        eprintln!();
    }

    if verify_links && format == OutputFormat::Json {
        eprintln!("{}", msgs.warn_verify_links_no_effect);
        eprintln!("{}", msgs.warn_verify_links_json_detail);
        eprintln!("{}", msgs.warn_verify_links_json_hint);
        eprintln!();
    }
}

/// Whether `--check-license` would run without any license allow/deny list (#1279).
///
/// True when license checking is on, the output format renders license results
/// (JSON already gets the "no effect" warning), and the resolved policy has empty
/// `allow` and `deny` lists. A policy with `unknown: deny` is excluded: packages
/// with no license are still flagged, so the check is not a no-op.
fn should_warn_no_license_policy(
    check_license: bool,
    format: OutputFormat,
    policy: Option<&LicensePolicy>,
) -> bool {
    check_license
        && format != OutputFormat::Json
        && policy.is_some_and(|p| {
            p.allow.is_empty() && p.deny.is_empty() && p.unknown != UnknownLicenseHandling::Deny
        })
}

/// Warns that `--check-license` has no allow/deny list to check against (#1279).
fn warn_if_no_license_policy(
    check_license: bool,
    format: OutputFormat,
    policy: Option<&LicensePolicy>,
    msgs: &Messages,
) {
    if should_warn_no_license_policy(check_license, format, policy) {
        eprintln!("{}", msgs.warn_check_license_no_policy);
        eprintln!();
    }
}

/// Prints an error and its full `source()` chain to stderr, localized via `msgs`.
///
/// Extracted from `render_error_chain` (which produces the string) so callers
/// decide between `eprint!` (here) and other output paths.
fn print_error_chain(e: &anyhow::Error, msgs: &Messages) {
    eprint!("{}", render_error_chain(e, msgs));
}

/// Call-site context for `build_sbom_request`: every `SbomRequest` input that
/// `build_sbom_request` does not read directly from `MergedConfig`.
///
/// `exclude_groups`, `suggest_fix`, `dry_run`, and `baseline` are resolved by
/// the caller, since each varies between normal and workspace mode:
/// `exclude_groups` requires I/O rooted at a different path per mode, workspace
/// mode always sets `suggest_fix: false` and `baseline: None`, and only normal
/// mode supports `--dry-run`.
///
/// `explain_package`, `show_dependency_tree`, and `dependency_tree_depth` come
/// straight from the raw `Args` because they intentionally have no config-file
/// tier (see Issue #767 for `explain_package`): they are one-off diagnostic/
/// visualization requests, not persistent policy settings, so the CLI > config
/// file > defaults merge that `MergedConfig` expresses doesn't apply to them.
struct SbomRequestContext {
    project_path: PathBuf,
    exclude_groups: Vec<String>,
    workspace_member: Option<String>,
    suggest_fix: bool,
    dry_run: bool,
    explain_package: Option<String>,
    show_dependency_tree: bool,
    dependency_tree_depth: Option<u32>,
    baseline: Option<crate::sbom_generation::domain::baseline::VulnerabilityBaseline>,
    locale: Locale,
}

/// Builds an `SbomRequest` via the builder pattern, shared between normal mode
/// (`run()`) and workspace mode (`run_workspace()`'s per-member loop).
fn build_sbom_request(merged: &MergedConfig, context: SbomRequestContext) -> Result<SbomRequest> {
    let include_dependency_info = merged.format == OutputFormat::Markdown;
    let dependency_tree_depth = context
        .dependency_tree_depth
        .unwrap_or(DEFAULT_DEPENDENCY_TREE_DEPTH) as usize;
    SbomRequest::builder()
        .project_path(context.project_path)
        .include_dependency_info(include_dependency_info)
        .exclude_patterns(merged.exclude_patterns.clone())
        .dry_run(context.dry_run)
        .check_cve(merged.check_cve)
        .severity_threshold_opt(merged.severity_threshold)
        .cvss_threshold_opt(merged.cvss_threshold)
        .ignore_cves(merged.ignore_cves.iter().map(CveIgnoreRule::from).collect())
        .check_license(merged.check_license)
        .license_policy(merged.license_policy.clone())
        .suggest_fix(context.suggest_fix)
        .check_abandoned(merged.check_abandoned)
        .abandoned_threshold_days(merged.abandoned_threshold_days)
        .check_yanked(merged.check_yanked)
        .check_fresh_releases(merged.check_fresh_releases)
        .fresh_release_days(merged.fresh_release_days)
        .check_non_pypi(merged.check_non_pypi)
        .check_exploitability(merged.check_exploitability)
        .exclude_groups(context.exclude_groups)
        .workspace_member(context.workspace_member)
        .target_python(merged.target_python.clone())
        .explain_package(context.explain_package)
        .show_dependency_tree(context.show_dependency_tree)
        .dependency_tree_depth(dependency_tree_depth)
        .baseline(context.baseline)
        .locale(context.locale)
        .build()
}

/// Builds the `PresenterType` for `--output`: a file when given, else stdout.
fn presenter_type_for(output: Option<String>) -> PresenterType {
    match output {
        Some(path) => PresenterType::File(PathBuf::from(path)),
        None => PresenterType::Stdout,
    }
}

/// Resolves the project's own name/version from the lockfile response, for use
/// as CycloneDX metadata.
fn resolve_project_component(
    response: &SbomResponse,
    project_path: &Path,
) -> Option<(String, String)> {
    let project_reader = FileSystemReader::new();
    project_reader
        .read_project_name(project_path)
        .ok()
        .and_then(|name| {
            let version = response
                .enriched_packages
                .iter()
                .find(|ep| ep.package.name() == name)
                .map(|ep| ep.package.version().to_string());
            version.map(|v| (name, v))
        })
}

/// Builds the read model, optionally verifies PyPI links, formats, and writes
/// the output via the given presenter. Returns whether vulnerabilities,
/// license violations, or abandoned packages were detected above threshold.
async fn render_and_present(
    response: SbomResponse,
    project_component_info: Option<(String, String)>,
    presenter_type: PresenterType,
    format: OutputFormat,
    verify_links: bool,
    locale: Locale,
    lockfile_uri: &str,
) -> Result<ExitCode> {
    let unevaluated_count = response.unevaluated_vulnerability_count();

    let applied_group_filter = response.applied_group_filter;

    let check_results = CheckResults {
        vulnerability_check_result: response.vulnerability_check_result,
        license_compliance_result: response.license_compliance_result,
        abandoned_packages_report: response.abandoned_packages_report,
        non_pypi_packages_report: response.non_pypi_packages_report,
        python_compatibility_report: response.python_compatibility_report,
        yanked_packages_report: response.yanked_packages_report,
        fresh_release_report: response.fresh_release_report,
        explain_view: response.explain_view,
        dependency_tree: response.dependency_tree,
        baseline_suppressed_count: response.baseline_suppressed_count,
    };

    let read_model = SbomReadModelBuilder::build_with_project(
        response.enriched_packages,
        &response.metadata,
        response.dependency_graph.as_ref(),
        project_component_info
            .as_ref()
            .map(|(n, v)| (n.as_str(), v.as_str())),
        response.upgrade_recommendations.as_deref(),
        &check_results,
        &applied_group_filter,
    );

    let verified_packages = if verify_links && format == OutputFormat::Markdown {
        let msgs = Messages::for_locale(locale);
        eprintln!("{}", msgs.progress_verifying_links);
        let pypi_verifier = PyPiLicenseRepository::new()?;
        let package_names: Vec<String> = read_model
            .components
            .iter()
            .map(|c| c.name.clone())
            .collect();
        Some(pypi_verifier.verify_packages(&package_names).await)
    } else {
        None
    };

    let formatter = FormatterFactory::create(format, verified_packages, locale, lockfile_uri);
    let formatted_output = formatter.format(&read_model)?;

    let presenter = PresenterFactory::create(presenter_type, locale);
    presenter.present(&formatted_output)?;

    let has_abandoned = check_results
        .abandoned_packages_report
        .as_ref()
        .map(|r| !r.is_empty())
        .unwrap_or(false);
    let has_yanked = check_results
        .yanked_packages_report
        .as_ref()
        .map(|r| !r.is_empty())
        .unwrap_or(false);
    let has_issues = response.has_vulnerabilities_above_threshold
        || response.has_license_violations
        || has_abandoned
        || has_yanked;

    Ok(scan_exit_code(has_issues, unevaluated_count))
}

/// Warns on stderr that the vulnerability check is incomplete, if any finding
/// could not be evaluated (#1278).
fn warn_if_unevaluated(unevaluated_count: usize, msgs: &Messages) {
    if unevaluated_count > 0 {
        eprintln!(
            "{}",
            Messages::format(
                msgs.warn_vulns_unevaluated,
                &[&unevaluated_count.to_string()],
            )
        );
    }
}

/// Entry point for the CLI application.
///
/// Parses arguments, dispatches to the appropriate mode (workspace, diff,
/// incident, or normal), and returns the process exit code.
pub async fn run_cli() -> ExitCode {
    // Parse first: clap handles --help, --version, and argument errors itself,
    // printing directly to stdout/stderr; `try_parse_args_from` translates
    // `clap::Error` into our `ExitCode`.
    let args = match try_parse_args_from(detect_locale(), std::env::args_os()) {
        Ok(args) => args,
        Err(e) => {
            // Clap prints help/version to stdout (use_stderr() == false → success)
            // and argument errors to stderr (use_stderr() == true → error exit).
            let _ = e.print();
            return if e.use_stderr() {
                ExitCode::InvalidArguments
            } else {
                ExitCode::Success
            };
        }
    };

    // Early locale: before the config file is loaded, use the CLI value or the
    // default (en). The resolved locale (CLI > config > default) is computed
    // inside each run_* function after the config file is loaded.
    let early_locale = args.lang.unwrap_or(Locale::En);
    let msgs = Messages::for_locale(early_locale);

    // Classify and validate --incident here rather than in a clap value parser,
    // so a malformed value is reported in the --lang locale (#963). Runs before
    // any file or network access; a rejected value is an argument error.
    let incident_target = match args.incident.as_deref().map(parse_incident_target) {
        None => None,
        Some(Ok(target)) => Some(target),
        Some(Err(e)) => {
            print_error_chain(&anyhow::Error::from(e), msgs);
            return ExitCode::InvalidArguments;
        }
    };

    // Handle --workspace mode before normal flow
    if args.workspace {
        let workspace_root = PathBuf::from(args.path.as_deref().unwrap_or("."));
        if let Some(target) = incident_target {
            match run_workspace_incident(args, workspace_root, target).await {
                Ok(verdict) => return incident_exit_code(verdict),
                Err(e) => {
                    print_error_chain(&e, msgs);
                    return ExitCode::ApplicationError;
                }
            }
        }
        match run_workspace(args, workspace_root).await {
            Ok(exit_code) => return exit_code,
            Err(e) => {
                print_error_chain(&e, msgs);
                return ExitCode::ApplicationError;
            }
        }
    }

    // Handle --init before normal flow
    if args.init {
        let dir = args.path.as_deref().unwrap_or(".");
        let dir_path = std::path::Path::new(dir);
        match config::generate_config_template(dir_path) {
            Ok(abs_path) => {
                let dir_display = abs_path.parent().unwrap_or(dir_path).display().to_string();
                eprintln!(
                    "{}",
                    Messages::format(
                        msgs.info_config_template_created,
                        &[config::CONFIG_FILENAME, &dir_display],
                    )
                );
                return ExitCode::Success;
            }
            Err(e) => {
                let err_text = render_config_error(&e, msgs);
                eprintln!("{}", Messages::format(msgs.error_init_failed, &[&err_text]));
                return ExitCode::ApplicationError;
            }
        }
    }

    // Handle --diff before normal flow
    if let Some(ref diff_arg) = args.diff {
        let source = determine_diff_source(diff_arg);
        match run_diff(args, source).await {
            Ok(exit_code) => return exit_code,
            Err(e) => {
                print_error_chain(&e, msgs);
                return ExitCode::ApplicationError;
            }
        }
    }

    // Handle --incident before normal flow
    if let Some(target) = incident_target {
        match run_incident(args, target).await {
            Ok(verdict) => return incident_exit_code(verdict),
            Err(e) => {
                print_error_chain(&e, msgs);
                return ExitCode::ApplicationError;
            }
        }
    }

    // Run the main application logic
    match run(args).await {
        Ok(exit_code) => exit_code,
        Err(e) => {
            print_error_chain(&e, msgs);
            ExitCode::ApplicationError
        }
    }
}

/// Runs the main application logic.
///
/// Returns the exit code decided by the findings (see `scan_exit_code`), or
/// `Err` for application errors.
async fn run(args: Args) -> Result<ExitCode> {
    // Display startup banner
    display_banner();

    let early_locale = args.lang.unwrap_or(Locale::En);

    // Validate project directory
    let project_dir = args.path.as_deref().unwrap_or(".");
    let project_path = PathBuf::from(project_dir);

    validate_project_path(&project_path)?;

    // Load config file (explicit path or auto-discovery)
    let config = load_config(&args, &project_path, early_locale)?;

    // Resolved locale: CLI > config file > default (en)
    let locale = resolve_lang(args.lang, config.as_ref().and_then(|c| c.lang.as_deref()));
    let msgs = Messages::for_locale(locale);

    // Merge CLI and config values
    let merged = merge_config(&args, &config)?;

    if merged.suggest_fix_config_ignored {
        eprintln!("{}", msgs.warn_suggest_fix_config_ignored);
    }

    warn_if_format_defaulted(
        args.format,
        config.as_ref().and_then(|c| c.format.as_deref()),
        msgs,
    );

    // Print startup warnings using the resolved format and check_license, so a
    // `format: markdown` (#822) or `check_license: true` (#828) set only via config
    // file (no corresponding CLI flag) is still correctly reflected.
    print_startup_warnings(merged.check_license, args.verify_links, merged.format, msgs);
    warn_if_no_license_policy(
        merged.check_license,
        merged.format,
        merged.license_policy.as_ref(),
        msgs,
    );

    // Create use case with injected dependencies
    let use_case = build_use_case(FileSystemReader::new(), locale, &merged)?;

    // Pre-flight check for --suggest-fix
    let suggest_fix = resolve_suggest_fix(merged.suggest_fix, &project_path, msgs);

    // Resolve exclude_groups: --production-only expands to all group names in the lockfile.
    let exclude_groups = resolve_exclude_groups(
        &FileSystemReader::new(),
        args.production_only,
        &merged.exclude_groups,
        &project_path,
        None,
    )?;

    // Load vulnerability baseline if --baseline is set
    let baseline_repo = BaselineFileRepository;
    let baseline = if let Some(ref baseline_path) = merged.baseline_file {
        match baseline_repo.load(Path::new(baseline_path))? {
            Some(b) => {
                eprintln!(
                    "{}",
                    Messages::format(msgs.progress_baseline_loaded, &[baseline_path])
                );
                Some(b)
            }
            None => {
                eprintln!(
                    "{}",
                    Messages::format(msgs.warn_baseline_not_found, &[baseline_path])
                );
                None
            }
        }
    } else {
        None
    };

    let update_baseline = args.update_baseline;

    // Create request using shared builder helper
    let request = build_sbom_request(
        &merged,
        SbomRequestContext {
            project_path: project_path.clone(),
            exclude_groups,
            workspace_member: None,
            suggest_fix,
            dry_run: args.dry_run,
            explain_package: args.explain.clone(),
            show_dependency_tree: args.show_dependency_tree,
            dependency_tree_depth: args.dependency_tree_depth,
            baseline,
            locale,
        },
    )?;

    // Re-bind locale from the validated request to ensure consistency
    let locale = request.locale;

    // Execute use case
    let response = use_case.execute(request).await?;

    // Update baseline file if --update-baseline is set
    if update_baseline {
        if let (Some(ref baseline_path), Some(ref vuln_result)) =
            (&merged.baseline_file, &response.vulnerability_check_result)
        {
            use crate::sbom_generation::domain::baseline::VulnerabilityBaseline;
            let mut all_vulns = vuln_result.above_threshold.clone();
            all_vulns.extend(vuln_result.below_threshold.clone());
            let new_baseline = VulnerabilityBaseline::from_report(&all_vulns);
            baseline_repo.save(Path::new(baseline_path), &new_baseline)?;
            let count_str = new_baseline.len().to_string();
            eprintln!(
                "{}",
                Messages::format(msgs.progress_baseline_updated, &[baseline_path, &count_str])
            );
        }
    }

    // Skip output generation for dry-run mode
    if args.dry_run {
        return Ok(ExitCode::Success);
    }

    // Display progress message
    eprintln!(
        "{}",
        FormatterFactory::progress_message(merged.format, locale)
    );

    // Determine project component for CycloneDX metadata before response is moved
    let project_component_info = resolve_project_component(&response, &project_path);

    let presenter_type = presenter_type_for(args.output);

    let verify_links = args.verify_links && merged.format == OutputFormat::Markdown;

    let unevaluated_count = response.unevaluated_vulnerability_count();

    let lockfile_uri = resolve_lockfile_uri(&project_path);
    let exit_code = render_and_present(
        response,
        project_component_info,
        presenter_type,
        merged.format,
        verify_links,
        locale,
        &lockfile_uri,
    )
    .await?;
    warn_if_unevaluated(unevaluated_count, msgs);

    Ok(exit_code)
}

/// Runs workspace mode: generates one SBOM per workspace member.
///
/// Reads `[manifest].members` from `workspace_root/uv.lock`, then for each
/// member runs `GenerateSbomUseCase` scoped to that member and writes the
/// output to `{member_path}/sbom.{ext}`. Prints a summary table when done,
/// then a warning naming the virtual root's dependency groups that no member
/// SBOM covers, if any (#1009).
///
/// Returns the exit code only after every member SBOM, the summary table, the
/// aggregate summary and the root-groups warning are written: 1 if any member
/// has a confirmed issue that would exit 1 in single-project mode (#1277),
/// otherwise 3 if any vulnerability could not be evaluated (#1278), otherwise 0.
async fn run_workspace(args: Args, workspace_root: PathBuf) -> Result<ExitCode> {
    display_banner();

    let early_locale = args.lang.unwrap_or(Locale::En);
    let early_msgs = Messages::for_locale(early_locale);

    let members = load_workspace_members(&workspace_root, early_msgs)?;

    let config = load_config(&args, &workspace_root, early_locale)?;

    let locale = resolve_lang(args.lang, config.as_ref().and_then(|c| c.lang.as_deref()));
    let msgs = Messages::for_locale(locale);
    let merged = merge_config(&args, &config)?;

    if merged.suggest_fix_config_ignored {
        eprintln!("{}", msgs.warn_suggest_fix_config_ignored);
    }

    if merged.format == OutputFormat::Sarif {
        eprintln!("{}", msgs.error_sarif_unsupported_workspace);
        process::exit(ExitCode::InvalidArguments.as_i32());
    }

    warn_if_format_defaulted(
        args.format,
        config.as_ref().and_then(|c| c.format.as_deref()),
        msgs,
    );
    print_startup_warnings(merged.check_license, args.verify_links, merged.format, msgs);

    // clap rejects --baseline with --workspace, so a value here can only come
    // from the config file (#1353).
    if merged.baseline_file.is_some() {
        eprintln!("{}\n", msgs.warn_workspace_baseline_file_ignored);
    }

    warn_if_no_license_policy(
        merged.check_license,
        merged.format,
        merged.license_policy.as_ref(),
        msgs,
    );

    // --production-only expands to the union of every member's group names.
    let workspace_exclude_groups = resolve_exclude_groups(
        &FileSystemReader::new(),
        args.production_only,
        &merged.exclude_groups,
        &workspace_root,
        Some(&members),
    )?;
    // Read before any member output is written, so a failure leaves no partial run.
    let root_groups =
        FileSystemReader::new().read_and_parse_virtual_root_group_roots(&workspace_root)?;

    let format_ext = match merged.format {
        OutputFormat::Json => "json",
        OutputFormat::Markdown => "md",
        OutputFormat::Sarif => unreachable!("SARIF rejected above"),
    };

    let mut summary: Vec<(String, PathBuf)> = Vec::new();
    let mut member_findings: Vec<MemberFindings> = Vec::new();
    let mut any_has_issues = false;

    for member in &members {
        if crate::shared::security::validate_path_containment(
            &workspace_root,
            &member.absolute_path,
        )
        .is_err()
        {
            continue;
        }

        eprintln!(
            "{}",
            Messages::format(msgs.workspace_processing_member, &[&member.name])
        );

        let lockfile_reader = MemberScopedLockfileReader::new(workspace_root.clone());
        let use_case = build_use_case(lockfile_reader, locale, &merged)?;

        let request = build_sbom_request(
            &merged,
            SbomRequestContext {
                project_path: member.absolute_path.clone(),
                exclude_groups: workspace_exclude_groups.clone(),
                workspace_member: Some(member.name.clone()),
                // --suggest-fix is conflicts_with = "workspace" (clap rejects
                // it), and the config `suggest_fix` key is CLI-only (ignored
                // with a warning by config_resolver), so this is always false here.
                suggest_fix: false,
                // --dry-run is conflicts_with = "workspace"; clap rejects the
                // combination at parse time.
                dry_run: false,
                // --explain is conflicts_with = "workspace"; clap rejects the
                // combination at parse time, so this is provably always None here.
                explain_package: None,
                show_dependency_tree: args.show_dependency_tree,
                dependency_tree_depth: args.dependency_tree_depth,
                // --baseline is conflicts_with = "workspace" (clap rejects it);
                // the config `baseline_file` key is ignored with the warning above.
                baseline: None,
                locale,
            },
        )?;

        let response = use_case.execute(request).await?;

        member_findings.push(MemberFindings::from_response(&member.name, &response));

        let output_path = member.absolute_path.join(format!("sbom.{}", format_ext));
        let presenter_type = PresenterType::File(output_path.clone());

        // verify_links (the `false`): --verify-links is conflicts_with =
        // "workspace"; clap rejects the combination at parse time.
        let member_exit_code = render_and_present(
            response,
            None,
            presenter_type,
            merged.format,
            false,
            locale,
            "uv.lock",
        )
        .await?;
        // Only a confirmed issue counts here; an unevaluated finding (exit 3) is
        // already summed through `unevaluated_cve_count` below.
        any_has_issues |= member_exit_code == ExitCode::VulnerabilitiesDetected;

        summary.push((member.name.clone(), output_path));
    }

    // Print summary table
    eprintln!("\n{}", msgs.workspace_summary_header);
    eprintln!("{}", "─".repeat(60));
    eprintln!(
        "{:<20} {}",
        msgs.workspace_col_member, msgs.workspace_col_output_file
    );
    eprintln!("{}", "─".repeat(60));
    for (name, path) in &summary {
        eprintln!("{:<20} {}", name, path.display());
    }
    eprintln!("{}", "─".repeat(60));

    let enabled_checks = EnabledChecks::from_merged(&merged);
    let aggregate_lines = render_workspace_aggregate(&member_findings, &enabled_checks, msgs);
    if !aggregate_lines.is_empty() {
        eprintln!();
        for line in aggregate_lines {
            eprintln!("{}", line);
        }
    }

    // No member SBOM follows the virtual root's own groups (#1009).
    if let Some(warning) =
        render_uncovered_root_groups_warning(&root_groups, &workspace_exclude_groups, msgs)
    {
        eprintln!("\n{}", warning);
    }

    let unevaluated_count = member_findings
        .iter()
        .map(|f| f.unevaluated_cve_count)
        .sum();
    warn_if_unevaluated(unevaluated_count, msgs);

    Ok(scan_exit_code(any_has_issues, unevaluated_count))
}

/// Validates the workspace root, reads `[manifest].members` from its uv.lock,
/// and prints how many members were found.
///
/// # Errors
/// Returns an error when the path is invalid, the lockfile cannot be read,
/// or the workspace has no members.
fn load_workspace_members(workspace_root: &Path, msgs: &Messages) -> Result<Vec<WorkspaceMember>> {
    validate_project_path(workspace_root)?;

    let members = UvWorkspaceReader::new().read_workspace_members(workspace_root)?;
    if members.is_empty() {
        anyhow::bail!("{}", msgs.error_no_workspace_members);
    }

    eprintln!(
        "{}\n",
        Messages::format(
            msgs.workspace_mode_members_found,
            &[&members.len().to_string()]
        )
    );
    Ok(members)
}

/// Runs --incident together with --workspace (#969): evaluates one advisory
/// (or manual range spec, #963) against every workspace member and prints one combined report to stdout.
///
/// Returns the workspace's overall verdict (the most actionable member
/// verdict), which `run_cli` maps to the exit code. No per-member `sbom.*` file
/// is written. `--output` cannot reach here: `--workspace` conflicts with it.
/// Config handling is the same as `run_incident`, rooted at the workspace.
/// Prints the uncovered virtual-root `[dependency-groups]` warning (#1009) on
/// stderr before the report, only when the run succeeds (#1010).
///
/// # Errors
/// The same as `run_incident`, plus an error when the workspace has no
/// members or a member is missing from the lockfile.
async fn run_workspace_incident(
    args: Args,
    workspace_root: PathBuf,
    target: IncidentTarget,
) -> Result<IncidentVerdictView> {
    display_banner();

    let early_locale = args.lang.unwrap_or(Locale::En);
    let early_msgs = Messages::for_locale(early_locale);
    let members = load_workspace_members(&workspace_root, early_msgs)?;

    let config = load_config(&args, &workspace_root, early_locale)?;

    let locale = resolve_lang(args.lang, config.as_ref().and_then(|c| c.lang.as_deref()));
    let msgs = Messages::for_locale(locale);
    let merged = merge_config(&args, &config)?;

    if merged.suggest_fix_config_ignored {
        eprintln!("{}", msgs.warn_suggest_fix_config_ignored);
    }

    let incident_format = match resolve_incident_format(args.format) {
        Ok(f) => f,
        Err(IncidentFormatError::SarifUnsupported) => {
            eprintln!("{}", msgs.error_sarif_unsupported_incident);
            process::exit(ExitCode::InvalidArguments.as_i32());
        }
    };

    let exclude_groups = resolve_exclude_groups(
        &FileSystemReader::new(),
        args.production_only,
        &merged.exclude_groups,
        &workspace_root,
        Some(&members),
    )?;
    // Read before any network request, so a failure leaves no partial run (#1009).
    let root_groups =
        FileSystemReader::new().read_and_parse_virtual_root_group_roots(&workspace_root)?;
    // Rendered now because `exclude_groups` moves into the request below.
    let root_groups_warning =
        render_uncovered_root_groups_warning(&root_groups, &exclude_groups, msgs);

    let request = WorkspaceIncidentRequest {
        target,
        workspace_root,
        member_names: members.into_iter().map(|member| member.name).collect(),
        exclude_patterns: merged.exclude_patterns.clone(),
        exclude_groups,
    };

    let use_case = RespondToIncidentUseCase::new(
        FileSystemReader::new(),
        FileSystemReader::new(),
        OsvClient::new(locale)?,
        PyPiReleaseClient::new()?,
        UvLockAdapter::new(),
        locale,
    );
    let report = use_case.execute_workspace(request).await?;

    let formatted = match incident_format {
        OutputFormat::Markdown => IncidentMarkdownFormatter::new(locale).format_workspace(&report),
        OutputFormat::Json => IncidentJsonFormatter::new().format_workspace(&report)?,
        OutputFormat::Sarif => unreachable!("SARIF rejected above"),
    };

    // No member scope follows the virtual root's own groups (#1009); stderr
    // only, so a piped report stays clean (#1010).
    if let Some(warning) = root_groups_warning {
        eprintln!("\n{}", warning);
    }

    let presenter = PresenterFactory::create(PresenterType::Stdout, locale);
    presenter.present(&formatted)?;

    Ok(report.overall)
}

/// Runs --diff mode: compares the current uv.lock against a base source.
///
/// Returns the exit code decided by the newly introduced vulnerabilities (see
/// `scan_exit_code`); without CVE checking it is always success.
async fn run_diff(args: Args, source: DiffSource) -> Result<ExitCode> {
    display_banner();

    let early_locale = args.lang.unwrap_or(Locale::En);
    let project_dir = args.path.as_deref().unwrap_or(".");
    let project_path = PathBuf::from(project_dir);
    validate_project_path(&project_path)?;

    let config = load_config(&args, &project_path, early_locale)?;

    let locale = resolve_lang(args.lang, config.as_ref().and_then(|c| c.lang.as_deref()));
    let msgs = Messages::for_locale(locale);
    let merged = merge_config(&args, &config)?;

    if merged.suggest_fix_config_ignored {
        eprintln!("{}", msgs.warn_suggest_fix_config_ignored);
    }

    if merged.format == OutputFormat::Sarif {
        eprintln!("{}", msgs.error_sarif_unsupported_diff);
        process::exit(ExitCode::InvalidArguments.as_i32());
    }

    warn_if_format_defaulted(
        args.format,
        config.as_ref().and_then(|c| c.format.as_deref()),
        msgs,
    );

    // clap rejects --baseline with --diff, so a value here can only come
    // from the config file (#1366).
    if merged.baseline_file.is_some() {
        eprintln!("{}\n", msgs.warn_diff_baseline_file_ignored);
    }

    let check_cve = merged.check_cve;
    let request = DiffRequest {
        source,
        project_path: project_path.clone(),
        check_cve,
        severity_threshold: merged.severity_threshold,
        cvss_threshold: merged.cvss_threshold,
    };

    let vulnerability_repository = if check_cve {
        Some(OsvClient::new(locale)?)
    } else {
        None
    };
    let use_case = GenerateDiffUseCase::new(
        FileSystemReader::new(),
        GitLockfileReader::new(),
        vulnerability_repository,
        locale,
    );
    let result = use_case.execute(request).await?;
    let diff = &result.diff;
    let cve_delta = result.cve_delta.as_ref();

    let formatted = match merged.format {
        OutputFormat::Markdown => DiffMarkdownFormatter::new(locale).format(diff, cve_delta),
        OutputFormat::Json => DiffJsonFormatter::new().format(diff, cve_delta)?,
        OutputFormat::Sarif => unreachable!("SARIF rejected above"),
    };

    let presenter = PresenterFactory::create(presenter_type_for(args.output), locale);
    presenter.present(&formatted)?;

    let new_count = cve_delta.map_or(0, |d| d.new.len());
    let unevaluated_count = cve_delta.map_or(0, |d| d.unevaluated_new_count());
    warn_if_unevaluated(unevaluated_count, msgs);

    Ok(scan_exit_code(
        new_count > unevaluated_count,
        unevaluated_count,
    ))
}

/// Runs --incident mode: evaluates one advisory against the project, or a
/// manual range spec without querying OSV (#963).
///
/// Returns the report's overall verdict, which `run_cli` maps to the exit code.
///
/// The config file is still loaded and merged, so an invalid config fails
/// here as in every mode, and its `exclude_packages` / `exclude_groups` scope
/// the report. Its `format` and check-related keys are never read: the format
/// is the CLI value or Markdown.
///
/// # Errors
/// Returns `IncidentError::AdvisoryNotFound` (localized by `render_error_chain`)
/// when the advisory ID is unknown to OSV, and an error when the project path
/// or config file is invalid, the lockfile cannot be read, a network request
/// fails, or the report cannot be written.
async fn run_incident(args: Args, target: IncidentTarget) -> Result<IncidentVerdictView> {
    display_banner();

    let early_locale = args.lang.unwrap_or(Locale::En);
    let project_dir = args.path.as_deref().unwrap_or(".");
    let project_path = PathBuf::from(project_dir);
    validate_project_path(&project_path)?;

    let config = load_config(&args, &project_path, early_locale)?;

    let locale = resolve_lang(args.lang, config.as_ref().and_then(|c| c.lang.as_deref()));
    let msgs = Messages::for_locale(locale);
    let merged = merge_config(&args, &config)?;

    if merged.suggest_fix_config_ignored {
        eprintln!("{}", msgs.warn_suggest_fix_config_ignored);
    }

    let incident_format = match resolve_incident_format(args.format) {
        Ok(f) => f,
        Err(IncidentFormatError::SarifUnsupported) => {
            eprintln!("{}", msgs.error_sarif_unsupported_incident);
            process::exit(ExitCode::InvalidArguments.as_i32());
        }
    };

    let exclude_groups = resolve_exclude_groups(
        &FileSystemReader::new(),
        args.production_only,
        &merged.exclude_groups,
        &project_path,
        None,
    )?;

    let request = IncidentRequest {
        target,
        project_path,
        exclude_patterns: merged.exclude_patterns.clone(),
        exclude_groups,
    };

    let use_case = RespondToIncidentUseCase::new(
        FileSystemReader::new(),
        FileSystemReader::new(),
        OsvClient::new(locale)?,
        PyPiReleaseClient::new()?,
        UvLockAdapter::new(),
        locale,
    );
    let report = use_case.execute(request).await?;

    let formatted = match incident_format {
        OutputFormat::Markdown => IncidentMarkdownFormatter::new(locale).format(&report),
        OutputFormat::Json => IncidentJsonFormatter::new().format(&report)?,
        OutputFormat::Sarif => unreachable!("SARIF rejected above"),
    };

    let presenter = PresenterFactory::create(presenter_type_for(args.output), locale);
    presenter.present(&formatted)?;

    Ok(report.overall)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(allow: &[&str], deny: &[&str], unknown: UnknownLicenseHandling) -> LicensePolicy {
        let allow: Vec<String> = allow.iter().map(|s| s.to_string()).collect();
        let deny: Vec<String> = deny.iter().map(|s| s.to_string()).collect();
        LicensePolicy::new(&allow, &deny, unknown)
    }

    #[test]
    fn test_should_warn_no_license_policy_true_for_empty_warn_policy() {
        let p = policy(&[], &[], UnknownLicenseHandling::Warn);
        assert!(should_warn_no_license_policy(
            true,
            OutputFormat::Markdown,
            Some(&p)
        ));
    }

    #[test]
    fn test_should_warn_no_license_policy_true_for_empty_allow_policy() {
        let p = policy(&[], &[], UnknownLicenseHandling::Allow);
        assert!(should_warn_no_license_policy(
            true,
            OutputFormat::Markdown,
            Some(&p)
        ));
    }

    #[test]
    fn test_should_warn_no_license_policy_false_when_check_license_off() {
        let p = policy(&[], &[], UnknownLicenseHandling::Warn);
        assert!(!should_warn_no_license_policy(
            false,
            OutputFormat::Markdown,
            Some(&p)
        ));
        assert!(!should_warn_no_license_policy(
            false,
            OutputFormat::Markdown,
            None
        ));
    }

    #[test]
    fn test_should_warn_no_license_policy_false_for_json_format() {
        let p = policy(&[], &[], UnknownLicenseHandling::Warn);
        assert!(!should_warn_no_license_policy(
            true,
            OutputFormat::Json,
            Some(&p)
        ));
    }

    #[test]
    fn test_should_warn_no_license_policy_false_with_allow_or_deny_list() {
        let allow = policy(&["MIT"], &[], UnknownLicenseHandling::Warn);
        let deny = policy(&[], &["GPL*"], UnknownLicenseHandling::Warn);
        assert!(!should_warn_no_license_policy(
            true,
            OutputFormat::Markdown,
            Some(&allow)
        ));
        assert!(!should_warn_no_license_policy(
            true,
            OutputFormat::Markdown,
            Some(&deny)
        ));
    }

    #[test]
    fn test_should_warn_no_license_policy_false_when_unknown_is_deny() {
        let p = policy(&[], &[], UnknownLicenseHandling::Deny);
        assert!(!should_warn_no_license_policy(
            true,
            OutputFormat::Markdown,
            Some(&p)
        ));
    }
}
