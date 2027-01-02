//! Aggregation and rendering for the `--workspace` mode aggregate summary.
//!
//! This module extracts per-member check results from a `SbomResponse` before
//! it is consumed by rendering/output, then renders an aggregate summary
//! covering only the checks that were actually enabled for the run. It also
//! renders the warning about a virtual root's dependency groups that no member
//! SBOM covers (#1009).

use crate::application::dto::SbomResponse;
use crate::cli::config_resolver::MergedConfig;
use crate::i18n::Messages;
use crate::ports::outbound::GroupRoots;
use crate::sbom_generation::domain::package::normalize_name;
use std::collections::{BTreeSet, HashSet};

/// Per-member check results extracted from a `SbomResponse`.
///
/// Must be built from `response` before it is moved into `render_and_present`,
/// since that call consumes the response by value.
#[derive(Debug, Clone)]
pub struct MemberFindings {
    pub member_name: String,
    pub actionable_cve_count: usize,
    /// Findings whose details could not be fetched (also in `actionable_cve_count`)
    pub unevaluated_cve_count: usize,
    pub has_license_violations: bool,
    pub has_abandoned_packages: bool,
    pub has_yanked_packages: bool,
    pub has_fresh_releases: bool,
    pub has_non_pypi_packages: bool,
    pub has_python_incompatibilities: bool,
}

impl MemberFindings {
    /// Extracts per-member findings from a completed `SbomResponse`, before it
    /// is moved into `render_and_present`.
    pub fn from_response(member_name: &str, response: &SbomResponse) -> Self {
        Self {
            member_name: member_name.to_string(),
            actionable_cve_count: response
                .vulnerability_check_result
                .as_ref()
                .map(|r| r.actionable_count())
                .unwrap_or(0),
            unevaluated_cve_count: response.unevaluated_vulnerability_count(),
            has_license_violations: response.has_license_violations,
            has_abandoned_packages: response
                .abandoned_packages_report
                .as_ref()
                .is_some_and(|r| !r.is_empty()),
            has_yanked_packages: response
                .yanked_packages_report
                .as_ref()
                .is_some_and(|r| !r.is_empty()),
            has_fresh_releases: response
                .fresh_release_report
                .as_ref()
                .is_some_and(|r| !r.is_empty()),
            has_non_pypi_packages: response
                .non_pypi_packages_report
                .as_ref()
                .is_some_and(|r| !r.is_empty()),
            has_python_incompatibilities: response
                .python_compatibility_report
                .as_ref()
                .is_some_and(|r| !r.is_empty()),
        }
    }
}

/// Which checks were actually requested for this workspace run.
///
/// Aggregate-summary line visibility is gated on this — not on whether a given
/// member's `Option` report field ended up `Some` — because a per-member check
/// can legitimately return `Ok(None)` even when enabled for the run (e.g. no
/// repository was wired for that check). Deriving visibility from report
/// presence would silently drop an enabled check's line, the inverse of the
/// Issue #669 failure mode (fabricated output for a check that never ran).
#[derive(Debug, Clone, Copy)]
pub struct EnabledChecks {
    pub cve: bool,
    pub license: bool,
    pub abandoned: bool,
    pub yanked: bool,
    pub fresh_releases: bool,
    pub non_pypi: bool,
    pub python_compatibility: bool,
}

impl EnabledChecks {
    /// Reads which checks were actually requested for this run from the resolved config.
    pub fn from_merged(merged: &MergedConfig) -> Self {
        Self {
            cve: merged.check_cve,
            license: merged.check_license,
            abandoned: merged.check_abandoned,
            yanked: merged.check_yanked,
            fresh_releases: merged.check_fresh_releases,
            non_pypi: merged.check_non_pypi,
            python_compatibility: merged.target_python.is_some(),
        }
    }

    fn any_enabled(&self) -> bool {
        self.cve
            || self.license
            || self.abandoned
            || self.yanked
            || self.fresh_releases
            || self.non_pypi
            || self.python_compatibility
    }
}

fn format_member_list(names: &[&str], msgs: &Messages) -> String {
    if names.is_empty() {
        msgs.workspace_aggregate_none.to_string()
    } else {
        names
            .iter()
            .map(|name| crate::shared::security::sanitize_control_chars(name))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Renders a "Members with <check>: a, b" line for members matching `predicate`,
/// substituted into `message_template` via [`Messages::format`].
fn render_member_list_line(
    findings: &[MemberFindings],
    predicate: impl Fn(&MemberFindings) -> bool,
    message_template: &str,
    msgs: &Messages,
) -> String {
    let names: Vec<&str> = findings
        .iter()
        .filter(|f| predicate(f))
        .map(|f| f.member_name.as_str())
        .collect();
    Messages::format(message_template, &[&format_member_list(&names, msgs)])
}

/// Renders the workspace aggregate summary as printable lines: a header, a
/// separator, one line per enabled check, and a closing separator.
///
/// Returns an empty `Vec` when no check was enabled for this run, so callers
/// can skip printing the section entirely.
pub fn render_workspace_aggregate(
    findings: &[MemberFindings],
    enabled: &EnabledChecks,
    msgs: &Messages,
) -> Vec<String> {
    if !enabled.any_enabled() {
        return Vec::new();
    }

    let separator = "─".repeat(60);
    let mut lines = vec![
        msgs.workspace_aggregate_header.to_string(),
        separator.clone(),
    ];

    if enabled.cve {
        let total: usize = findings.iter().map(|f| f.actionable_cve_count).sum();
        lines.push(Messages::format(
            msgs.workspace_aggregate_total_cves,
            &[&total.to_string()],
        ));
    }
    if enabled.license {
        lines.push(render_member_list_line(
            findings,
            |f| f.has_license_violations,
            msgs.workspace_aggregate_license_violations,
            msgs,
        ));
    }
    if enabled.abandoned {
        lines.push(render_member_list_line(
            findings,
            |f| f.has_abandoned_packages,
            msgs.workspace_aggregate_abandoned,
            msgs,
        ));
    }
    if enabled.yanked {
        lines.push(render_member_list_line(
            findings,
            |f| f.has_yanked_packages,
            msgs.workspace_aggregate_yanked,
            msgs,
        ));
    }
    if enabled.fresh_releases {
        lines.push(render_member_list_line(
            findings,
            |f| f.has_fresh_releases,
            msgs.workspace_aggregate_fresh_releases,
            msgs,
        ));
    }
    if enabled.non_pypi {
        lines.push(render_member_list_line(
            findings,
            |f| f.has_non_pypi_packages,
            msgs.workspace_aggregate_non_pypi,
            msgs,
        ));
    }
    if enabled.python_compatibility {
        lines.push(render_member_list_line(
            findings,
            |f| f.has_python_incompatibilities,
            msgs.workspace_aggregate_python_incompatible,
            msgs,
        ));
    }

    lines.push(separator);
    lines
}

/// Renders the warning about the virtual workspace root's dependency groups
/// that no member SBOM covers: the root's group names minus `excluded`, sorted.
///
/// Member traversal never follows the root's `[manifest.dependency-groups]`, so
/// packages reachable only through them are in no SBOM. Names are compared
/// after PEP 735 normalization, as `--exclude-groups` matches them (#1015);
/// the warning prints the lockfile's own spelling. Returns `None` when every root
/// group is excluded or the root declares none. Shared by `run_workspace` and
/// `run_workspace_incident` (#1010).
pub fn render_uncovered_root_groups_warning(
    root_groups: &GroupRoots,
    excluded: &[String],
    msgs: &Messages,
) -> Option<String> {
    let excluded: HashSet<String> = excluded.iter().map(|e| normalize_name(e)).collect();
    let uncovered: BTreeSet<&str> = root_groups
        .keys()
        .map(String::as_str)
        .filter(|group| !excluded.contains(&normalize_name(group)))
        .collect();
    if uncovered.is_empty() {
        return None;
    }

    let names = uncovered
        .into_iter()
        .map(crate::shared::security::sanitize_control_chars)
        .collect::<Vec<_>>()
        .join(", ");
    Some(format!(
        "{}\n{}",
        Messages::format(msgs.warn_workspace_root_groups_uncovered, &[&names]),
        msgs.warn_workspace_root_groups_uncovered_hint
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::read_models::abandoned_package::AbandonedPackagesReport;
    use crate::application::read_models::non_pypi_package::NonPyPiPackagesReport;
    use crate::application::read_models::python_compatibility::PythonCompatibilityReport;
    use crate::i18n::Locale;
    use crate::sbom_generation::domain::services::VulnerabilityCheckResult;
    use crate::sbom_generation::domain::vulnerability::PackageVulnerabilities;
    use crate::sbom_generation::domain::vulnerability::{Severity, Vulnerability};
    use crate::sbom_generation::services::SbomGenerator;

    fn findings(member_name: &str, cve: usize, license: bool) -> MemberFindings {
        MemberFindings {
            member_name: member_name.to_string(),
            actionable_cve_count: cve,
            unevaluated_cve_count: 0,
            has_license_violations: license,
            has_abandoned_packages: false,
            has_yanked_packages: false,
            has_fresh_releases: false,
            has_non_pypi_packages: false,
            has_python_incompatibilities: false,
        }
    }

    fn disabled_checks() -> EnabledChecks {
        EnabledChecks {
            cve: false,
            license: false,
            abandoned: false,
            yanked: false,
            fresh_releases: false,
            non_pypi: false,
            python_compatibility: false,
        }
    }

    #[test]
    fn test_render_sanitizes_control_chars_in_member_names() {
        let msgs = Messages::for_locale(Locale::En);
        let members = vec![findings("api\x1b[31m\u{202E}", 0, true)];
        let enabled = EnabledChecks {
            license: true,
            ..disabled_checks()
        };

        let joined = render_workspace_aggregate(&members, &enabled, msgs).join("\n");

        assert!(!joined.contains('\x1b'), "ANSI escape leaked: {joined:?}");
        assert!(
            !joined.contains('\u{202E}'),
            "bidi override leaked: {joined:?}"
        );
        assert!(joined.contains("api"));
    }

    #[test]
    fn test_render_sums_cve_across_members() {
        let msgs = Messages::for_locale(Locale::En);
        let members = vec![
            findings("api", 2, false),
            findings("worker", 0, false),
            findings("gateway", 5, false),
        ];
        let enabled = EnabledChecks {
            cve: true,
            ..disabled_checks()
        };

        let lines = render_workspace_aggregate(&members, &enabled, msgs);

        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0], "📊 Workspace Aggregate Summary");
        assert_eq!(lines[2], "Total actionable CVEs: 7");
    }

    #[test]
    fn test_render_only_includes_enabled_check_lines() {
        let msgs = Messages::for_locale(Locale::En);
        let members = vec![findings("api", 3, true)];
        let enabled = EnabledChecks {
            cve: true,
            ..disabled_checks()
        };

        let lines = render_workspace_aggregate(&members, &enabled, msgs);

        assert!(!lines.iter().any(|l| l.contains("license")));
        assert!(!lines.iter().any(|l| l.contains("abandoned")));
        assert!(!lines.iter().any(|l| l.contains("fresh releases")));
        assert!(!lines.iter().any(|l| l.contains("non-PyPI")));
        assert!(!lines.iter().any(|l| l.contains("Python-incompatible")));
    }

    #[test]
    fn test_render_empty_violator_list_renders_none() {
        let msgs = Messages::for_locale(Locale::En);
        let members = vec![findings("api", 0, false), findings("worker", 0, false)];
        let enabled = EnabledChecks {
            license: true,
            ..disabled_checks()
        };

        let lines = render_workspace_aggregate(&members, &enabled, msgs);

        assert_eq!(lines[2], "Members with license policy violations: none");
    }

    #[test]
    fn test_render_lists_violating_members() {
        let msgs = Messages::for_locale(Locale::En);
        let members = vec![
            findings("api", 0, false),
            findings("worker", 0, true),
            findings("gateway", 0, true),
        ];
        let enabled = EnabledChecks {
            license: true,
            ..disabled_checks()
        };

        let lines = render_workspace_aggregate(&members, &enabled, msgs);

        assert_eq!(
            lines[2],
            "Members with license policy violations: worker, gateway"
        );
    }

    #[test]
    fn test_render_lists_members_with_fresh_releases() {
        let msgs = Messages::for_locale(Locale::En);
        let mut worker = findings("worker", 0, false);
        worker.has_fresh_releases = true;
        let members = vec![findings("api", 0, false), worker];
        let enabled = EnabledChecks {
            fresh_releases: true,
            ..disabled_checks()
        };

        let lines = render_workspace_aggregate(&members, &enabled, msgs);

        assert_eq!(lines.len(), 4);
        assert_eq!(lines[2], "Members with fresh releases: worker");
    }

    #[test]
    fn test_render_fresh_releases_line_shows_none_when_enabled_without_findings() {
        let msgs = Messages::for_locale(Locale::Ja);
        let members = vec![findings("api", 0, false)];
        let enabled = EnabledChecks {
            fresh_releases: true,
            ..disabled_checks()
        };

        let lines = render_workspace_aggregate(&members, &enabled, msgs);

        assert_eq!(
            lines[2],
            format!(
                "新規リリースがあるメンバー: {}",
                msgs.workspace_aggregate_none
            )
        );
    }

    #[test]
    fn test_render_returns_empty_when_no_check_enabled() {
        let msgs = Messages::for_locale(Locale::En);
        let members = vec![findings("api", 0, false)];

        let lines = render_workspace_aggregate(&members, &disabled_checks(), msgs);

        assert!(lines.is_empty());
    }

    #[test]
    fn test_from_response_defaults_to_false_and_zero_when_reports_absent() {
        let response = SbomResponse::builder()
            .metadata(SbomGenerator::generate_default_metadata())
            .build()
            .expect("should build minimal response");

        let findings = MemberFindings::from_response("api", &response);

        assert_eq!(findings.actionable_cve_count, 0);
        assert!(!findings.has_license_violations);
        assert!(!findings.has_abandoned_packages);
        assert!(!findings.has_fresh_releases);
        assert!(!findings.has_non_pypi_packages);
        assert!(!findings.has_python_incompatibilities);
    }

    #[test]
    fn test_from_response_reports_fresh_releases() {
        use crate::application::read_models::{FreshReleaseReport, FreshReleaseView};
        use chrono::{TimeZone, Utc};

        let empty = SbomResponse::builder()
            .metadata(SbomGenerator::generate_default_metadata())
            .fresh_release_report(FreshReleaseReport::default())
            .build()
            .expect("should build response with empty fresh release report");
        assert!(!MemberFindings::from_response("api", &empty).has_fresh_releases);

        let with_finding = SbomResponse::builder()
            .metadata(SbomGenerator::generate_default_metadata())
            .fresh_release_report(FreshReleaseReport {
                findings: vec![FreshReleaseView {
                    name: "new-lib".to_string(),
                    version: "1.0.0".to_string(),
                    is_direct: false,
                    upload_time: Utc.with_ymd_and_hms(2026, 12, 18, 0, 0, 0).unwrap(),
                    days_since_release: 2,
                }],
                threshold_days: 7,
            })
            .build()
            .expect("should build response with a fresh release finding");
        assert!(MemberFindings::from_response("api", &with_finding).has_fresh_releases);
    }

    #[test]
    fn test_from_response_reports_false_for_empty_reports() {
        let response = SbomResponse::builder()
            .metadata(SbomGenerator::generate_default_metadata())
            .abandoned_packages_report(AbandonedPackagesReport::default())
            .non_pypi_packages_report(NonPyPiPackagesReport::default())
            .python_compatibility_report(PythonCompatibilityReport {
                target_python: "3.13".to_string(),
                incompatible: vec![],
            })
            .build()
            .expect("should build response with empty reports");

        let findings = MemberFindings::from_response("api", &response);

        assert!(!findings.has_abandoned_packages);
        assert!(!findings.has_non_pypi_packages);
        assert!(!findings.has_python_incompatibilities);
    }

    #[test]
    fn test_from_response_extracts_actionable_cve_count() {
        let vulnerability = Vulnerability::new(
            "CVE-2024-0001".to_string(),
            None,
            Severity::High,
            None,
            None,
            vec![],
        )
        .expect("valid vulnerability");
        let above_threshold = vec![PackageVulnerabilities::new(
            "requests".to_string(),
            "2.31.0".to_string(),
            vec![
                vulnerability,
                Vulnerability::without_details("CVE-2024-0002".to_string())
                    .expect("valid vulnerability"),
            ],
        )];
        let vulnerability_check_result = VulnerabilityCheckResult {
            above_threshold,
            below_threshold: Vec::new(),
            threshold_exceeded: true,
            ..Default::default()
        };

        let response = SbomResponse::builder()
            .metadata(SbomGenerator::generate_default_metadata())
            .vulnerability_check_result(vulnerability_check_result)
            .build()
            .expect("should build response with vulnerability result");

        let findings = MemberFindings::from_response("api", &response);

        assert_eq!(findings.actionable_cve_count, 2);
        assert_eq!(findings.unevaluated_cve_count, 1);
    }

    #[test]
    fn test_enabled_checks_from_merged_reflects_run_flags() {
        let checks = EnabledChecks {
            cve: true,
            license: false,
            abandoned: true,
            yanked: false,
            fresh_releases: false,
            non_pypi: false,
            python_compatibility: true,
        };

        assert!(checks.any_enabled());

        let none_enabled = disabled_checks();
        assert!(!none_enabled.any_enabled());
    }

    // --- render_uncovered_root_groups_warning tests (#1009) ---

    fn root_groups(names: &[&str]) -> GroupRoots {
        names
            .iter()
            .map(|name| (name.to_string(), vec![format!("{name}-root")]))
            .collect()
    }

    fn excluded(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn test_root_groups_warning_none_without_root_groups() {
        let msgs = Messages::for_locale(Locale::En);

        let warning = render_uncovered_root_groups_warning(&root_groups(&[]), &[], msgs);

        assert!(warning.is_none());
    }

    #[test]
    fn test_root_groups_warning_none_when_every_root_group_is_excluded() {
        let msgs = Messages::for_locale(Locale::En);

        let warning = render_uncovered_root_groups_warning(
            &root_groups(&["lint", "docs"]),
            &excluded(&["docs", "lint", "dev"]),
            msgs,
        );

        assert!(warning.is_none());
    }

    #[test]
    fn test_root_groups_warning_lists_only_uncovered_groups_sorted() {
        let msgs = Messages::for_locale(Locale::En);

        let warning = render_uncovered_root_groups_warning(
            &root_groups(&["test", "lint", "docs"]),
            &excluded(&["test", "unrelated"]),
            msgs,
        )
        .unwrap();

        assert_eq!(
            warning,
            format!(
                "⚠️  Warning: Workspace root dependency group(s) not covered by any member SBOM: docs, lint\n{}",
                msgs.warn_workspace_root_groups_uncovered_hint
            )
        );
    }

    #[test]
    fn test_root_groups_warning_matches_normalized_group_names() {
        let msgs = Messages::for_locale(Locale::En);

        let warning = render_uncovered_root_groups_warning(
            &root_groups(&["lint", "type-check"]),
            &excluded(&["Lint", "Type.Check"]),
            msgs,
        );

        assert!(warning.is_none());
    }

    #[test]
    fn test_root_groups_warning_normalizes_lockfile_group_names() {
        let msgs = Messages::for_locale(Locale::En);

        let warning = render_uncovered_root_groups_warning(
            &root_groups(&["Type_Check"]),
            &excluded(&["type--check"]),
            msgs,
        );

        assert!(warning.is_none());
    }

    #[test]
    fn test_root_groups_warning_prints_lockfile_spelling() {
        let msgs = Messages::for_locale(Locale::En);

        let warning = render_uncovered_root_groups_warning(
            &root_groups(&["Docs_Site", "lint"]),
            &excluded(&["LINT"]),
            msgs,
        )
        .unwrap();

        assert!(warning.contains(": Docs_Site\n"));
    }

    #[test]
    fn test_root_groups_warning_renders_in_japanese() {
        let msgs = Messages::for_locale(Locale::Ja);

        let warning =
            render_uncovered_root_groups_warning(&root_groups(&["lint"]), &[], msgs).unwrap();

        assert!(warning.starts_with(
            "⚠️  警告: どのメンバーの SBOM にも含まれないワークスペースルートの依存グループ: lint\n"
        ));
        assert!(warning.ends_with(msgs.warn_workspace_root_groups_uncovered_hint));
    }
}
