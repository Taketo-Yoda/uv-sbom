pub mod config_resolver;
pub mod entrypoint;
pub mod error_display;
pub mod exclude_groups;
pub mod exit_code;
pub mod export_vex;
pub mod incident;
pub mod locale;
pub mod runner;
pub mod sarif_location;
pub mod startup_warnings;
pub mod workspace_summary;

use std::ffi::OsString;

use clap::{Arg, ArgAction, Command, CommandFactory, FromArgMatches, Parser};

use crate::application::dto::OutputFormat;
use crate::i18n::{HelpMessages, Locale};
use crate::sbom_generation::domain::vulnerability::Severity;

/// Command-line arguments.
//
// The fields carry no `///` doc comments on purpose: clap would read them as
// help text, but every help string (and the program `about`) is injected at
// runtime from `HelpMessages` by [`build_command`], so `--help` can follow the
// detected locale (#1190). A new option needs its help string in
// `HelpMessages` — see `.claude/conventions/i18n.md` → "`--help` strings".
// Plain `//` comments below are developer notes and never reach `--help`.
#[derive(Parser, Debug)]
#[command(name = "uv-sbom")]
#[command(version)]
pub struct Args {
    // No clap default, so an explicit `--format json` is distinguishable from no
    // flag: normal mode resolves CLI > config > json, and incident mode uses the
    // CLI value or markdown without reading the config file's `format` (#968).
    #[arg(short, long)]
    pub format: Option<OutputFormat>,

    #[arg(short, long)]
    pub path: Option<String>,

    #[arg(short, long)]
    pub output: Option<String>,

    #[arg(short, long = "exclude", value_name = "PATTERN")]
    pub exclude: Vec<String>,

    #[arg(long, conflicts_with = "workspace")]
    pub dry_run: bool,

    #[arg(long)]
    pub no_check_cve: bool,

    #[arg(long, value_parser = parse_severity_threshold, group = "threshold", conflicts_with = "no_check_cve")]
    pub severity_threshold: Option<Severity>,

    #[arg(long, value_parser = parse_cvss_threshold, group = "threshold", conflicts_with = "no_check_cve")]
    pub cvss_threshold: Option<f32>,

    #[arg(long, conflicts_with_all = ["no_check_cve", "workspace"])]
    pub suggest_fix: bool,

    #[arg(long, conflicts_with = "workspace")]
    pub verify_links: bool,

    #[arg(short = 'c', long = "config", value_name = "PATH")]
    pub config: Option<String>,

    #[arg(long, conflicts_with = "config")]
    pub no_config: bool,

    #[arg(short = 'i', long = "ignore-cve", value_name = "CVE_ID")]
    pub ignore_cve: Vec<String>,

    #[arg(long)]
    pub check_license: bool,

    #[arg(long)]
    pub check_abandoned: bool,

    #[arg(long, value_name = "DAYS", requires = "check_abandoned")]
    pub abandoned_threshold_days: Option<u64>,

    #[arg(long)]
    pub check_yanked: bool,

    #[arg(long)]
    pub check_fresh_releases: bool,

    #[arg(long, value_name = "DAYS", requires = "check_fresh_releases")]
    pub fresh_release_days: Option<u64>,

    #[arg(long)]
    pub check_non_pypi: bool,

    #[arg(long, conflicts_with = "no_check_cve")]
    pub check_exploitability: bool,

    #[arg(long, value_delimiter = ',', requires = "check_license")]
    pub license_allow: Vec<String>,

    #[arg(long, value_delimiter = ',', requires = "check_license")]
    pub license_deny: Vec<String>,

    #[arg(long, conflicts_with = "workspace")]
    pub init: bool,

    #[arg(long, conflicts_with = "output")]
    pub workspace: bool,

    #[arg(long, value_name = "REF_OR_PATH", conflicts_with_all = ["workspace", "init"])]
    pub diff: Option<String>,

    #[arg(long, value_parser = parse_lang)]
    pub lang: Option<Locale>,

    #[arg(long, value_delimiter = ',')]
    pub exclude_groups: Vec<String>,

    #[arg(long, conflicts_with = "exclude_groups")]
    pub production_only: bool,

    #[arg(long, value_name = "VERSION")]
    pub target_python: Option<String>,

    // `--help` (long help) also prints `HelpMessages::explain_note`, which
    // states that this flag intentionally has no config-file key (#767).
    #[arg(long, value_name = "PACKAGE_NAME", conflicts_with = "workspace")]
    pub explain: Option<String>,

    #[arg(long, value_name = "PATH", conflicts_with_all = ["no_check_cve", "workspace", "diff"])]
    pub baseline: Option<String>,

    #[arg(long, requires = "baseline")]
    pub update_baseline: bool,

    // `--help` (long help) also prints `HelpMessages::show_dependency_tree_note`
    // (no config-file key, same rationale as `--explain`, #767).
    #[arg(long)]
    pub show_dependency_tree: bool,

    #[arg(long, value_name = "DEPTH", requires = "show_dependency_tree")]
    pub dependency_tree_depth: Option<u32>,

    // Developer notes:
    // - The value is parsed after `--lang` is known (by
    //   `cli::incident::parse_incident_target` in `main`), not by a clap value
    //   parser, so that a malformed value is reported in the user's language
    //   (#963, #832).
    // - Intentionally has no config-file key: this is a one-off incident query,
    //   not a persistent policy setting (same rationale as `--explain`, see
    //   Issue #767).
    #[arg(
        long,
        value_name = "ID_OR_RANGE",
        conflicts_with_all = INCIDENT_CONFLICTS,
    )]
    pub incident: Option<String>,

    #[arg(long, value_name = "PROFILE")]
    pub check_minimum_elements: Option<String>,

    // A separate output mode (#1412, parent #1247): writes a CycloneDX VEX
    // document built from suppressions instead of an SBOM, without scanning
    // dependencies. Intentionally has no config-file key: a config key would
    // turn every run into a VEX export (same rationale as `--explain`, #767).
    #[arg(long, conflicts_with_all = EXPORT_VEX_CONFLICTS)]
    pub export_vex: bool,
}

/// Builds the clap [`Command`] for [`Args`] with every help string taken from
/// [`HelpMessages`] for `locale` (#1190).
///
/// `Args` keeps `#[derive(Parser)]` for argument definitions and validation;
/// this only injects the localized text: the program `about`, each option's
/// help (plus the long-help-only notes shown by `--help`), and the `Usage` and
/// `Options` section headings via [`help_template`]. clap's built-in
/// `-h, --help` and `-V, --version` flags are replaced by explicit `help` /
/// `version` args with the same IDs, flags, and actions (#1259), because clap
/// does not let `mut_arg` change the auto-generated ones. With [`Locale::En`] the
/// rendered `-h` / `--help` output is byte-for-byte the pre-#1236 output,
/// pinned by `tests/fixtures/help/`.
pub fn build_command(locale: Locale) -> Command {
    let h = HelpMessages::for_locale(locale);
    let cmd = Args::command().about(h.about);
    let template = help_template(&cmd, h);
    // `mut_arg` IDs are the `Args` field names; clap panics on an unknown ID,
    // so a renamed field fails every test that builds the command.
    cmd.help_template(template)
        .disable_help_flag(true)
        .disable_version_flag(true)
        .mut_arg("format", |a| a.help(h.format))
        .mut_arg("path", |a| a.help(h.path))
        .mut_arg("output", |a| a.help(h.output))
        .mut_arg("exclude", |a| a.help(h.exclude))
        .mut_arg("dry_run", |a| a.help(h.dry_run))
        .mut_arg("no_check_cve", |a| a.help(h.no_check_cve))
        .mut_arg("severity_threshold", |a| a.help(h.severity_threshold))
        .mut_arg("cvss_threshold", |a| a.help(h.cvss_threshold))
        .mut_arg("suggest_fix", |a| a.help(h.suggest_fix))
        .mut_arg("verify_links", |a| a.help(h.verify_links))
        .mut_arg("config", |a| a.help(h.config))
        .mut_arg("no_config", |a| a.help(h.no_config))
        .mut_arg("ignore_cve", |a| a.help(h.ignore_cve))
        .mut_arg("check_license", |a| a.help(h.check_license))
        .mut_arg("check_abandoned", |a| a.help(h.check_abandoned))
        .mut_arg("abandoned_threshold_days", |a| {
            a.help(h.abandoned_threshold_days)
        })
        .mut_arg("check_yanked", |a| a.help(h.check_yanked))
        .mut_arg("check_fresh_releases", |a| a.help(h.check_fresh_releases))
        .mut_arg("fresh_release_days", |a| a.help(h.fresh_release_days))
        .mut_arg("check_non_pypi", |a| a.help(h.check_non_pypi))
        .mut_arg("check_exploitability", |a| a.help(h.check_exploitability))
        .mut_arg("license_allow", |a| a.help(h.license_allow))
        .mut_arg("license_deny", |a| a.help(h.license_deny))
        .mut_arg("init", |a| a.help(h.init))
        .mut_arg("workspace", |a| a.help(h.workspace))
        .mut_arg("diff", |a| a.help(h.diff))
        .mut_arg("lang", |a| a.help(h.lang))
        .mut_arg("exclude_groups", |a| a.help(h.exclude_groups))
        .mut_arg("production_only", |a| a.help(h.production_only))
        .mut_arg("target_python", |a| a.help(h.target_python))
        .mut_arg("explain", |a| {
            a.help(h.explain)
                .long_help(with_note(h.explain, h.explain_note))
        })
        .mut_arg("baseline", |a| a.help(h.baseline))
        .mut_arg("update_baseline", |a| a.help(h.update_baseline))
        .mut_arg("show_dependency_tree", |a| {
            a.help(h.show_dependency_tree).long_help(with_note(
                h.show_dependency_tree,
                h.show_dependency_tree_note,
            ))
        })
        .mut_arg("dependency_tree_depth", |a| a.help(h.dependency_tree_depth))
        .mut_arg("incident", |a| a.help(h.incident))
        .mut_arg("check_minimum_elements", |a| {
            a.help(h.check_minimum_elements)
        })
        .mut_arg("export_vex", |a| a.help(h.export_vex))
        // Added after every `Args` option, so they render last, help before
        // version, as clap's auto-generated flags did.
        .arg(
            Arg::new("help")
                .short('h')
                .long("help")
                .action(ArgAction::Help)
                .help(h.help)
                .long_help(h.help_long),
        )
        .arg(
            Arg::new("version")
                .short('V')
                .long("version")
                .action(ArgAction::Version)
                .help(h.version),
        )
}

/// Parses `args` (including the program name) with the help localized for
/// `locale`. Errors are formatted against the localized command, as
/// [`Parser::try_parse_from`] does for the derived one.
pub fn try_parse_args_from<I, T>(locale: Locale, args: I) -> Result<Args, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let mut cmd = build_command(locale);
    let mut matches = cmd.try_get_matches_from_mut(args)?;
    Args::from_arg_matches_mut(&mut matches).map_err(|e| e.format(&mut cmd))
}

/// Long help for an option: its short help, a blank line, then `note`. This is
/// the shape clap derives from a two-paragraph doc comment.
fn with_note(help: &str, note: &str) -> String {
    format!("{help}\n\n{note}")
}

/// clap's default help template with the `Usage` and `Options` headings taken
/// from `h` instead of clap's hardcoded English, styled as clap styles them.
///
/// `{options}` is used instead of `{all-args}` because `{all-args}` hardcodes
/// the `Options:` heading. That is equivalent here because `Args` has no
/// positional arguments, subcommands, custom help headings, or hidden options;
/// the English fixture test fails if that stops being true.
fn help_template(cmd: &Command, h: &HelpMessages) -> String {
    let styles = cmd.get_styles();
    let usage = styles.get_usage();
    let header = styles.get_header();
    format!(
        "{{before-help}}{{about-with-newline}}\n\
         {}{}:{} {{usage}}\n\
         \n\
         {}{}:{}\n\
         {{options}}{{after-help}}",
        usage.render(),
        h.usage_heading,
        usage.render_reset(),
        header.render(),
        h.options_heading,
        header.render_reset(),
    )
}

/// Flags rejected together with `--incident`: other modes, and checks or
/// filters that do not apply to a single-advisory report. `--workspace` is
/// allowed (#969); it still rejects `--output` on its own.
const INCIDENT_CONFLICTS: [&str; 21] = [
    "diff",
    "init",
    "dry_run",
    "explain",
    "show_dependency_tree",
    "no_check_cve",
    "baseline",
    "update_baseline",
    "suggest_fix",
    "check_license",
    "check_abandoned",
    "check_yanked",
    "check_fresh_releases",
    "check_non_pypi",
    "check_exploitability",
    "target_python",
    "severity_threshold",
    "cvss_threshold",
    "ignore_cve",
    "verify_links",
    "check_minimum_elements",
];

/// Flags rejected together with `--export-vex` (#1412): other modes, and scan
/// checks, filters, and output formats that do not apply to a VEX document,
/// which is always CycloneDX JSON built from suppressions alone. Allowed:
/// `--path`, `--output`, `--config`, `--no-config`, `--ignore-cve`,
/// `--baseline`, and `--lang`. Options that already `require` a listed flag
/// (e.g. `--license-allow`, `--dependency-tree-depth`) are rejected through it.
const EXPORT_VEX_CONFLICTS: [&str; 25] = [
    "diff",
    "incident",
    "workspace",
    "init",
    "dry_run",
    "explain",
    "show_dependency_tree",
    "no_check_cve",
    "update_baseline",
    "suggest_fix",
    "check_license",
    "check_abandoned",
    "check_yanked",
    "check_fresh_releases",
    "check_non_pypi",
    "check_exploitability",
    "target_python",
    "severity_threshold",
    "cvss_threshold",
    "verify_links",
    "check_minimum_elements",
    "format",
    "exclude",
    "exclude_groups",
    "production_only",
];

/// Default depth limit for `--show-dependency-tree` when `--dependency-tree-depth`
/// is not explicitly provided.
pub const DEFAULT_DEPENDENCY_TREE_DEPTH: u32 = 3;

fn parse_lang(s: &str) -> Result<Locale, String> {
    Locale::from_str(s)
        .ok_or_else(|| format!("Invalid language: '{}'. Supported languages: en, ja", s))
}

fn parse_severity_threshold(s: &str) -> Result<Severity, String> {
    match s.to_lowercase().as_str() {
        "low" => Ok(Severity::Low),
        "medium" => Ok(Severity::Medium),
        "high" => Ok(Severity::High),
        "critical" => Ok(Severity::Critical),
        _ => Err(format!(
            "Invalid severity: {}. Valid values: low, medium, high, critical",
            s
        )),
    }
}

fn parse_cvss_threshold(s: &str) -> Result<f32, String> {
    let threshold: f32 = s
        .parse()
        .map_err(|_| "CVSS threshold must be a number".to_string())?;

    if !(0.0..=10.0).contains(&threshold) {
        return Err("CVSS threshold must be between 0.0 and 10.0".to_string());
    }
    Ok(threshold)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_lang_valid() {
        assert_eq!(parse_lang("en").unwrap(), Locale::En);
        assert_eq!(parse_lang("ja").unwrap(), Locale::Ja);
    }

    #[test]
    fn test_parse_lang_invalid() {
        let result = parse_lang("fr");
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .contains("Invalid language: 'fr'. Supported languages: en, ja"));

        let result = parse_lang("EN");
        assert!(result.is_err());

        let result = parse_lang("");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_severity_threshold_valid() {
        assert_eq!(parse_severity_threshold("low").unwrap(), Severity::Low);
        assert_eq!(
            parse_severity_threshold("medium").unwrap(),
            Severity::Medium
        );
        assert_eq!(parse_severity_threshold("high").unwrap(), Severity::High);
        assert_eq!(
            parse_severity_threshold("critical").unwrap(),
            Severity::Critical
        );
    }

    #[test]
    fn test_parse_severity_threshold_case_insensitive() {
        assert_eq!(parse_severity_threshold("LOW").unwrap(), Severity::Low);
        assert_eq!(
            parse_severity_threshold("Medium").unwrap(),
            Severity::Medium
        );
        assert_eq!(parse_severity_threshold("HIGH").unwrap(), Severity::High);
        assert_eq!(
            parse_severity_threshold("CRITICAL").unwrap(),
            Severity::Critical
        );
    }

    #[test]
    fn test_parse_severity_threshold_invalid() {
        let result = parse_severity_threshold("none");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Invalid severity"));

        let result = parse_severity_threshold("unknown");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_cvss_threshold_valid() {
        assert_eq!(parse_cvss_threshold("0.0").unwrap(), 0.0);
        assert_eq!(parse_cvss_threshold("5.5").unwrap(), 5.5);
        assert_eq!(parse_cvss_threshold("10.0").unwrap(), 10.0);
        assert_eq!(parse_cvss_threshold("7").unwrap(), 7.0);
    }

    #[test]
    fn test_parse_cvss_threshold_invalid_range() {
        let result = parse_cvss_threshold("-1.0");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("between 0.0 and 10.0"));

        let result = parse_cvss_threshold("11.0");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("between 0.0 and 10.0"));
    }

    #[test]
    fn test_parse_cvss_threshold_invalid_format() {
        let result = parse_cvss_threshold("abc");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("must be a number"));
    }

    #[test]
    fn test_target_python_flag_parses() {
        let args = Args::parse_from(["uv-sbom", "--target-python", "3.13"]);
        assert_eq!(args.target_python.as_deref(), Some("3.13"));
    }

    #[test]
    fn test_target_python_flag_absent_by_default() {
        let args = Args::parse_from(["uv-sbom"]);
        assert!(args.target_python.is_none());
    }

    #[test]
    fn test_explain_flag_parses() {
        let args = Args::parse_from(["uv-sbom", "--explain", "requests"]);
        assert_eq!(args.explain.as_deref(), Some("requests"));
    }

    #[test]
    fn test_explain_flag_absent_by_default() {
        let args = Args::parse_from(["uv-sbom"]);
        assert!(args.explain.is_none());
    }

    #[test]
    fn test_explain_conflicts_with_workspace() {
        use clap::error::ErrorKind;

        let result = Args::try_parse_from(["uv-sbom", "--explain", "requests", "--workspace"]);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().kind(), ErrorKind::ArgumentConflict);
    }

    #[test]
    fn test_workspace_conflicts_with_unsupported_flags() {
        use clap::error::ErrorKind;

        // Workspace mode never honored these flags; clap rejects them so they
        // are not silently ignored (#1329, #1354).
        for flags in [
            &["--dry-run"][..],
            &["--init"][..],
            &["--baseline", "baseline.json"][..],
            &["--suggest-fix"][..],
            &["--verify-links"][..],
        ] {
            let mut argv = vec!["uv-sbom", "--workspace"];
            argv.extend_from_slice(flags);
            let result = Args::try_parse_from(&argv);
            assert!(
                result.is_err(),
                "{flags:?} should conflict with --workspace"
            );
            assert_eq!(
                result.unwrap_err().kind(),
                ErrorKind::ArgumentConflict,
                "{flags:?}"
            );
        }
    }

    #[test]
    fn test_diff_conflicts_with_baseline() {
        use clap::error::ErrorKind;

        let result =
            Args::try_parse_from(["uv-sbom", "--diff", "HEAD", "--baseline", "baseline.json"]);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().kind(), ErrorKind::ArgumentConflict);
    }

    #[test]
    fn test_diff_conflicts_with_update_baseline() {
        use clap::error::ErrorKind;

        let result = Args::try_parse_from([
            "uv-sbom",
            "--diff",
            "HEAD",
            "--baseline",
            "baseline.json",
            "--update-baseline",
        ]);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().kind(), ErrorKind::ArgumentConflict);
    }

    #[test]
    fn test_update_baseline_rejected_with_workspace() {
        let result = Args::try_parse_from([
            "uv-sbom",
            "--workspace",
            "--baseline",
            "baseline.json",
            "--update-baseline",
        ]);
        assert_eq!(
            result.unwrap_err().kind(),
            clap::error::ErrorKind::ArgumentConflict
        );
    }

    #[test]
    fn test_suggest_fix_and_baseline_still_conflict_with_no_check_cve() {
        use clap::error::ErrorKind;

        for flags in [&["--suggest-fix"][..], &["--baseline", "baseline.json"][..]] {
            let mut argv = vec!["uv-sbom", "--no-check-cve"];
            argv.extend_from_slice(flags);
            let result = Args::try_parse_from(&argv);
            assert_eq!(
                result.unwrap_err().kind(),
                ErrorKind::ArgumentConflict,
                "{flags:?}"
            );
        }
    }

    #[test]
    fn test_unsupported_workspace_flags_parse_without_workspace() {
        let args = Args::try_parse_from([
            "uv-sbom",
            "--dry-run",
            "--suggest-fix",
            "--verify-links",
            "--baseline",
            "baseline.json",
        ])
        .unwrap();
        assert!(args.dry_run && args.suggest_fix && args.verify_links);
        assert_eq!(args.baseline.as_deref(), Some("baseline.json"));
    }

    #[test]
    fn test_init_parses_without_workspace() {
        let args = Args::try_parse_from(["uv-sbom", "--init"]).unwrap();
        assert!(args.init);
        assert!(!args.workspace);
    }

    #[test]
    fn test_init_incident_workspace_rejected() {
        let result = Args::try_parse_from([
            "uv-sbom",
            "--init",
            "--incident",
            "GHSA-xxxx-xxxx-xxxx",
            "--workspace",
        ]);
        assert_eq!(
            result.unwrap_err().kind(),
            clap::error::ErrorKind::ArgumentConflict
        );
    }

    #[test]
    fn test_explain_allowed_with_format_markdown() {
        let result =
            Args::try_parse_from(["uv-sbom", "--format", "markdown", "--explain", "requests"]);
        assert!(result.is_ok());
    }

    #[test]
    fn test_show_dependency_tree_flag_absent_by_default() {
        let args = Args::parse_from(["uv-sbom"]);
        assert!(!args.show_dependency_tree);
        assert!(args.dependency_tree_depth.is_none());
    }

    #[test]
    fn test_show_dependency_tree_flag_parses() {
        let args = Args::parse_from(["uv-sbom", "--show-dependency-tree"]);
        assert!(args.show_dependency_tree);
    }

    #[test]
    fn test_dependency_tree_depth_parses_with_show_dependency_tree() {
        let args = Args::parse_from([
            "uv-sbom",
            "--show-dependency-tree",
            "--dependency-tree-depth",
            "5",
        ]);
        assert!(args.show_dependency_tree);
        assert_eq!(args.dependency_tree_depth, Some(5));
    }

    #[test]
    fn test_dependency_tree_depth_requires_show_dependency_tree() {
        use clap::error::ErrorKind;

        let result = Args::try_parse_from(["uv-sbom", "--dependency-tree-depth", "5"]);
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err().kind(),
            ErrorKind::MissingRequiredArgument
        );
    }

    #[test]
    fn test_format_absent_by_default() {
        let args = Args::parse_from(["uv-sbom"]);
        assert!(args.format.is_none());
    }

    #[test]
    fn test_format_explicit_json_is_some() {
        let args = Args::parse_from(["uv-sbom", "--format", "json"]);
        assert_eq!(args.format, Some(OutputFormat::Json));
    }

    #[test]
    fn test_check_fresh_releases_flag() {
        let args = Args::parse_from(["uv-sbom", "--check-fresh-releases"]);
        assert!(args.check_fresh_releases);
        assert_eq!(args.fresh_release_days, None);
    }

    #[test]
    fn test_fresh_release_days_flag() {
        let args = Args::parse_from([
            "uv-sbom",
            "--check-fresh-releases",
            "--fresh-release-days",
            "3",
        ]);
        assert_eq!(args.fresh_release_days, Some(3));
    }

    #[test]
    fn test_fresh_release_days_requires_check_fresh_releases() {
        use clap::error::ErrorKind;

        let result = Args::try_parse_from(["uv-sbom", "--fresh-release-days", "3"]);
        assert_eq!(
            result.unwrap_err().kind(),
            ErrorKind::MissingRequiredArgument
        );
    }

    #[test]
    fn test_incident_flag_keeps_raw_value() {
        // Classification and validation happen in `cli::incident`, after the
        // locale is known.
        let args = Args::parse_from(["uv-sbom", "--incident", "requests>=2.0,<2.31.0"]);
        assert_eq!(args.incident.as_deref(), Some("requests>=2.0,<2.31.0"));
    }

    #[test]
    fn test_incident_conflicts_with_each_listed_flag() {
        use clap::error::ErrorKind;

        let cases: [&[&str]; 21] = [
            &["--diff", "HEAD"],
            &["--init"],
            &["--dry-run"],
            &["--explain", "requests"],
            &["--show-dependency-tree"],
            &["--no-check-cve"],
            &["--baseline", "baseline.json"],
            &["--baseline", "baseline.json", "--update-baseline"],
            &["--suggest-fix"],
            &["--check-license"],
            &["--check-abandoned"],
            &["--check-yanked"],
            &["--check-fresh-releases"],
            &["--check-non-pypi"],
            &["--check-exploitability"],
            &["--target-python", "3.13"],
            &["--severity-threshold", "high"],
            &["--cvss-threshold", "7.0"],
            &["--ignore-cve", "CVE-2024-1"],
            &["--verify-links"],
            &["--check-minimum-elements", "cisa2026"],
        ];
        assert_eq!(cases.len(), INCIDENT_CONFLICTS.len());
        for extra in cases {
            let mut argv = vec!["uv-sbom", "--incident", "CVE-2023-32681"];
            argv.extend_from_slice(extra);
            let result = Args::try_parse_from(&argv);
            assert_eq!(
                result.unwrap_err().kind(),
                ErrorKind::ArgumentConflict,
                "expected a conflict for {extra:?}"
            );
        }
    }

    #[test]
    fn test_export_vex_flag_absent_by_default() {
        let args = Args::parse_from(["uv-sbom"]);
        assert!(!args.export_vex);
    }

    #[test]
    fn test_export_vex_conflicts_with_each_listed_flag() {
        use clap::error::ErrorKind;

        let cases: [&[&str]; 25] = [
            &["--diff", "HEAD"],
            &["--incident", "CVE-2023-32681"],
            &["--workspace"],
            &["--init"],
            &["--dry-run"],
            &["--explain", "requests"],
            &["--show-dependency-tree"],
            &["--no-check-cve"],
            &["--baseline", "baseline.json", "--update-baseline"],
            &["--suggest-fix"],
            &["--check-license"],
            &["--check-abandoned"],
            &["--check-yanked"],
            &["--check-fresh-releases"],
            &["--check-non-pypi"],
            &["--check-exploitability"],
            &["--target-python", "3.13"],
            &["--severity-threshold", "high"],
            &["--cvss-threshold", "7.0"],
            &["--verify-links"],
            &["--check-minimum-elements", "cisa2026"],
            &["--format", "json"],
            &["--exclude", "foo"],
            &["--exclude-groups", "dev"],
            &["--production-only"],
        ];
        assert_eq!(cases.len(), EXPORT_VEX_CONFLICTS.len());
        for extra in cases {
            let mut argv = vec!["uv-sbom", "--export-vex"];
            argv.extend_from_slice(extra);
            let result = Args::try_parse_from(&argv);
            assert_eq!(
                result.unwrap_err().kind(),
                ErrorKind::ArgumentConflict,
                "expected a conflict for {extra:?}"
            );
        }
    }

    #[test]
    fn test_export_vex_accepts_suppression_and_output_flags() {
        let args = Args::try_parse_from([
            "uv-sbom",
            "--export-vex",
            "--path",
            "proj",
            "--output",
            "vex.json",
            "--config",
            "cfg.yml",
            "--ignore-cve",
            "CVE-2024-1",
            "--baseline",
            "baseline.json",
            "--lang",
            "ja",
        ])
        .unwrap();
        assert!(args.export_vex);
        assert_eq!(args.output.as_deref(), Some("vex.json"));
        assert_eq!(args.baseline.as_deref(), Some("baseline.json"));
        assert_eq!(args.ignore_cve, vec!["CVE-2024-1".to_string()]);
        assert!(Args::try_parse_from(["uv-sbom", "--export-vex", "--no-config"]).is_ok());
    }

    #[test]
    fn test_incident_accepts_scope_and_output_flags() {
        let result = Args::try_parse_from([
            "uv-sbom",
            "--incident",
            "CVE-2023-32681",
            "-p",
            "examples/sample-project",
            "-o",
            "report.md",
            "-e",
            "internal-*",
            "--exclude-groups",
            "dev",
            "--lang",
            "ja",
            "--format",
            "json",
            "-c",
            "uv-sbom.config.yml",
        ]);
        assert!(result.is_ok(), "{:?}", result.err());

        let result = Args::try_parse_from([
            "uv-sbom",
            "--incident",
            "CVE-2023-32681",
            "--production-only",
        ]);
        assert!(result.is_ok());
    }

    /// The English `-h` / `--help` rendered by `build_command` must stay
    /// byte-for-byte the pre-#1236 output (#1190), captured in
    /// `tests/fixtures/help/` from the binary before help strings moved to
    /// `HelpMessages`. `tests/e2e_test.rs` checks the same files against the
    /// real binary.
    #[test]
    fn test_build_command_en_help_matches_fixture() {
        let mut cmd = build_command(Locale::En);
        assert_eq!(
            cmd.render_help().to_string(),
            include_str!("../../tests/fixtures/help/en_short.txt")
        );
        let mut cmd = build_command(Locale::En);
        assert_eq!(
            cmd.render_long_help().to_string(),
            include_str!("../../tests/fixtures/help/en_long.txt")
        );
    }

    /// The built-in `-h, --help` / `-V, --version` descriptions follow the
    /// locale (#1259): `-h` shows `help`, `--help` shows `help_long`, and
    /// Japanese help carries no English description for them.
    #[test]
    fn test_build_command_localizes_help_and_version_flags() {
        let ja = HelpMessages::for_locale(Locale::Ja);
        let short = build_command(Locale::Ja).render_help().to_string();
        assert!(short.contains(&format!("  -h, --help\n          {}\n", ja.help)));
        assert!(short.contains(&format!("  -V, --version\n          {}\n", ja.version)));
        let long = build_command(Locale::Ja).render_long_help().to_string();
        assert!(long.contains(&format!("  -h, --help\n          {}\n", ja.help_long)));
        assert!(long.contains(&format!("  -V, --version\n          {}\n", ja.version)));
        for rendered in [short, long] {
            assert!(!rendered.contains("Print help"), "{rendered}");
            assert!(!rendered.contains("Print version"), "{rendered}");
        }
    }

    /// Every option gets its help from `HelpMessages`, in every locale: an
    /// `Args` field with no `mut_arg` in `build_command` would render with an
    /// empty description, since `Args` has no doc comments.
    #[test]
    fn test_build_command_sets_help_for_every_option() {
        for locale in [Locale::En, Locale::Ja] {
            let help = HelpMessages::for_locale(locale);
            let mut cmd = build_command(locale);
            cmd.build();
            assert_eq!(
                cmd.get_about().map(|s| s.to_string()).as_deref(),
                Some(help.about)
            );
            let options: Vec<_> = cmd
                .get_arguments()
                .filter(|a| !matches!(a.get_id().as_str(), "help" | "version"))
                .collect();
            assert_eq!(options.len(), 38, "Args option count changed");
            for arg in options {
                let text = arg.get_help().map(|s| s.to_string()).unwrap_or_default();
                assert!(!text.is_empty(), "--{} has no help text", arg.get_id());
            }
        }
    }

    #[test]
    fn test_build_command_uses_localized_headings() {
        for locale in [Locale::En, Locale::Ja] {
            let help = HelpMessages::for_locale(locale);
            let rendered = build_command(locale).render_help().to_string();
            assert!(rendered.contains(&format!("{}: uv-sbom [OPTIONS]", help.usage_heading)));
            assert!(rendered.contains(&format!("\n{}:\n", help.options_heading)));
        }
    }

    /// `Locale::Ja` renders the Japanese table (#1237): headings, about, option
    /// help, and — in long help only — the notes.
    #[test]
    fn test_build_command_ja_renders_japanese_help() {
        let help = HelpMessages::for_locale(Locale::Ja);

        let short = build_command(Locale::Ja).render_help().to_string();
        assert!(short.starts_with(help.about), "{short}");
        assert!(short.contains("使い方: uv-sbom [OPTIONS]"), "{short}");
        assert!(short.contains("\nオプション:\n"), "{short}");
        assert!(short.contains(help.format), "{short}");
        assert!(!short.contains(help.explain_note), "{short}");

        let long = build_command(Locale::Ja).render_long_help().to_string();
        assert!(long.contains(help.incident), "{long}");
        assert!(long.contains(help.explain_note), "{long}");
        assert!(long.contains(help.show_dependency_tree_note), "{long}");
        assert!(!long.contains("Output format: json or markdown"), "{long}");
    }

    #[test]
    fn test_try_parse_args_from_parses_like_derived_parser() {
        let args = try_parse_args_from(
            Locale::En,
            [
                "uv-sbom", "--format", "markdown", "--lang", "ja", "-e", "a", "-e", "b",
            ],
        )
        .unwrap();
        assert!(matches!(args.format, Some(OutputFormat::Markdown)));
        assert_eq!(args.lang, Some(Locale::Ja));
        assert_eq!(args.exclude, vec!["a", "b"]);
    }

    #[test]
    fn test_try_parse_args_from_reports_help_and_errors() {
        use clap::error::ErrorKind;

        let err = try_parse_args_from(Locale::En, ["uv-sbom", "--help"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DisplayHelp);
        assert!(!err.use_stderr());

        let err = try_parse_args_from(Locale::En, ["uv-sbom", "--no-such-flag"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnknownArgument);
        assert!(err.use_stderr());

        let err = try_parse_args_from(Locale::En, ["uv-sbom", "--lang", "fr"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ValueValidation);

        // The explicit help/version args (#1259) keep clap's behavior: both
        // locales still display help / the version, and errors still point
        // at `--help`.
        for locale in [Locale::En, Locale::Ja] {
            for (flag, kind) in [
                ("-h", ErrorKind::DisplayHelp),
                ("--help", ErrorKind::DisplayHelp),
                ("-V", ErrorKind::DisplayVersion),
                ("--version", ErrorKind::DisplayVersion),
            ] {
                let err = try_parse_args_from(locale, ["uv-sbom", flag]).unwrap_err();
                assert_eq!(err.kind(), kind, "{flag} in {locale:?}");
                assert!(!err.use_stderr(), "{flag} in {locale:?}");
            }
            let err = try_parse_args_from(locale, ["uv-sbom", "--no-such-flag"]).unwrap_err();
            assert!(
                err.render()
                    .to_string()
                    .contains("For more information, try '--help'."),
                "{locale:?}"
            );
        }
    }

    #[test]
    fn test_incident_accepts_workspace_but_not_with_output() {
        use clap::error::ErrorKind;

        let args = Args::try_parse_from([
            "uv-sbom",
            "--incident",
            "CVE-2023-32681",
            "--workspace",
            "--production-only",
        ])
        .unwrap();
        assert!(args.workspace);
        assert_eq!(args.incident.as_deref(), Some("CVE-2023-32681"));

        let result = Args::try_parse_from([
            "uv-sbom",
            "--incident",
            "CVE-2023-32681",
            "--workspace",
            "-o",
            "report.md",
        ]);
        assert_eq!(result.unwrap_err().kind(), ErrorKind::ArgumentConflict);
    }
}
