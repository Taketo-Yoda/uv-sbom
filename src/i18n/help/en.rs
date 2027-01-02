//! English (`Locale::En`) `--help` string table.

use super::HelpMessages;

/// English `--help` strings, injected by `cli::build_command`. They reproduce
/// the help clap derived from the `Args` doc comments before #1236 (lines
/// joined with one space, no trailing period on short help); the rendered
/// output is pinned by `tests/fixtures/help/`.
pub(super) static EN_HELP_MESSAGES: HelpMessages = HelpMessages {
    about: "Generate SBOMs for Python projects managed by uv",
    usage_heading: "Usage",
    options_heading: "Options",

    format: "Output format: json, markdown, or sarif (default: json; markdown in --incident mode)",
    path: "Path to the project directory (defaults to current directory)",
    output: "Output file path (if not specified, outputs to stdout)",
    exclude: "Exclude packages matching patterns (supports wildcards: *) Can be specified multiple times: -e \"pkg-a\" -e \"debug-*\"",
    dry_run: "Validate configuration without performing network operations or generating output",
    no_check_cve: "Disable CVE vulnerability checking (enabled by default) Vulnerability data provided by OSV (https://osv.dev) under CC-BY 4.0",
    severity_threshold: "Severity threshold for vulnerability check (low/medium/high/critical)",
    cvss_threshold: "CVSS threshold for vulnerability check (0.0-10.0)",
    suggest_fix: "Suggest upgrade paths for vulnerable transitive dependencies",
    verify_links: "Verify PyPI links exist before generating hyperlinks (requires network access, Markdown format only)",
    config: "Explicit config file path (overrides auto-discovery)",
    no_config: "Disable config file auto-discovery (use only CLI flags)",
    ignore_cve: "CVE IDs to ignore (can be specified multiple times)",
    check_license: "Check license compliance against a policy (Markdown format only)",
    check_abandoned: "Check for abandoned/unmaintained packages (no upstream release within threshold days)",
    abandoned_threshold_days: "Inactivity threshold in days for abandoned-package detection (default: 730)",
    check_yanked: "Check for locked package versions that have been yanked on PyPI",
    check_fresh_releases: "Warn about locked package versions published to PyPI within the last --fresh-release-days days",
    fresh_release_days: "Age threshold in days for --check-fresh-releases (default: 7)",
    check_non_pypi: "Check for packages sourced from non-PyPI origins (git, path, url, private registries)",
    check_exploitability: "Enrich CVE results with EPSS scores and CISA KEV status (requires CVE checking)",
    license_allow: "Allowed license patterns (comma-separated, requires --check-license) Supports wildcards: \"MIT,Apache-2.0,BSD-*\"",
    license_deny: "Denied license patterns (comma-separated, requires --check-license) Supports wildcards: \"GPL-*,AGPL-*\"",
    init: "Generate a uv-sbom.config.yml template file",
    workspace: "Analyze all workspace members (requires a uv workspace root with [manifest] in uv.lock)",
    diff: "Compare current uv.lock against a base (git ref, tag, commit SHA, or path to a uv.lock file)",
    lang: "Output language for human-readable formats: en (default) or ja",
    exclude_groups: "Exclude packages reachable only through the specified dependency groups (comma-separated). Example: --exclude-groups dev,test,lint",
    production_only: "Exclude all non-default dependency groups (production-only mode). Equivalent to --exclude-groups <all-groups>",
    target_python: "Target Python version for compatibility checking (PEP 440 format, e.g. 3.13)",
    explain: "Trace the dependency path(s) from direct dependencies to the given package (Markdown format only)",
    baseline: "Path to a vulnerability baseline file for suppressing previously-accepted findings",
    update_baseline: "Update the baseline file with all current vulnerability findings after SBOM generation",
    show_dependency_tree: "Render an ASCII tree visualization of the direct→transitive dependency structure (Markdown format only)",
    dependency_tree_depth: "Maximum depth for the dependency tree visualization (default: 3)",
    incident: "Incident response: check whether one advisory (GHSA-, PYSEC-, CVE-, OSV- or MAL- ID) affects this project, whether the fix is released, and which command to run. For an advisory not yet in OSV, pass a quoted package range instead, e.g. \"foo<2.3.2\" or \"foo>=2.0,<2.3.2\" (operators >=, <, <= only; the quotes are needed because < is a shell redirection). Outputs Markdown unless --format is given. With --workspace, evaluates every workspace member and prints one combined report. The config file's `format` and vulnerability/license/maintenance check keys are ignored in this mode",

    check_minimum_elements: "Validate SBOM against a minimum-elements profile (cisa2026/bsi/cra)",
    export_vex: "Export CycloneDX VEX JSON from the config file's ignore_cves, --ignore-cve and --baseline suppressions instead of an SBOM (no dependency scan). Writes to stdout, or to --output",

    help: "Print help (see more with '--help')",
    help_long: "Print help (see a summary with '-h')",
    version: "Print version",

    explain_note: "Intentionally has no config-file key: this is a one-off diagnostic query, not a persistent policy setting (see Issue #767).",
    show_dependency_tree_note: "Intentionally has no config-file key: this is a one-off visualization request, not a persistent policy setting (same rationale as `--explain`, see Issue #767).",
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::Locale;

    #[test]
    fn test_help_for_locale_en_returns_english_table() {
        let help = HelpMessages::for_locale(Locale::En);
        assert!(std::ptr::eq(help, &EN_HELP_MESSAGES));
        assert_eq!(
            help.about,
            "Generate SBOMs for Python projects managed by uv"
        );
        assert_eq!(help.usage_heading, "Usage");
        assert_eq!(help.options_heading, "Options");
    }
}
