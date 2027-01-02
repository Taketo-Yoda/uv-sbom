mod field_resolvers;
mod license_policy_resolver;
mod list_merge;
mod loader;

use crate::application::dto::OutputFormat;
use crate::config::{ConfigError, ConfigFile, IgnoreCve};
use crate::sbom_generation::domain::license_policy::LicensePolicy;
use crate::sbom_generation::domain::vulnerability::Severity;
use crate::sbom_generation::domain::MinimumElementsProfile;
use crate::shared::Result;
pub use field_resolvers::resolve_lang;
use field_resolvers::{
    resolve_abandoned_threshold_days, resolve_baseline_file, resolve_check_cve,
    resolve_check_minimum_elements, resolve_cvss_threshold, resolve_exclude_groups, resolve_flag,
    resolve_format, resolve_fresh_release_days, resolve_severity_threshold, resolve_target_python,
    validate_config_check_minimum_elements, validate_config_format, validate_config_lang,
    validate_config_severity_threshold,
};
use license_policy_resolver::resolve_license_policy;
use list_merge::{merge_ignore_cves, merge_string_lists};

use super::Args;

pub use loader::load_config;

/// Merged configuration after combining CLI arguments and config file values.
#[derive(Debug)]
pub struct MergedConfig {
    pub format: OutputFormat,
    pub exclude_patterns: Vec<String>,
    pub check_cve: bool,
    pub severity_threshold: Option<Severity>,
    pub cvss_threshold: Option<f32>,
    pub ignore_cves: Vec<IgnoreCve>,
    pub check_license: bool,
    pub license_policy: Option<LicensePolicy>,
    pub suggest_fix: bool,
    /// True when the config file sets `suggest_fix: true` but the CLI omits `--suggest-fix`;
    /// the caller emits a localized warning after locale resolution (#1297).
    pub suggest_fix_config_ignored: bool,
    pub check_abandoned: bool,
    pub abandoned_threshold_days: u64,
    pub check_yanked: bool,
    /// Whether to warn about locked package versions published to PyPI recently.
    pub check_fresh_releases: bool,
    /// Age threshold in days for fresh-release detection.
    pub fresh_release_days: u64,
    pub check_non_pypi: bool,
    /// Whether to enrich CVE results with EPSS scores and CISA KEV status.
    pub check_exploitability: bool,
    /// Dependency groups whose exclusively-reachable packages should be excluded from the SBOM.
    /// Populated from `--exclude-groups` (CLI) or `exclude_groups` (config file).
    /// When `--production-only` is set, `cli::exclude_groups` overrides this with all group
    /// names from the lockfile, since that resolution requires I/O that config_resolver must
    /// not perform.
    pub exclude_groups: Vec<String>,
    /// Target Python version for compatibility checking (PEP 440 format).
    /// Populated from `--target-python` (CLI) or `target_python` (config file).
    pub target_python: Option<String>,
    /// Path to a vulnerability baseline file.
    /// Populated from `--baseline` (CLI) or `baseline_file` (config file).
    pub baseline_file: Option<String>,
    /// Minimum-elements compliance profile for SBOM validation.
    /// Populated from `--check-minimum-elements` (CLI) or `check_minimum_elements` (config file).
    pub check_minimum_elements: Option<MinimumElementsProfile>,
}

fn validate_license_patterns(patterns: &[String], location_prefix: &str) -> Result<()> {
    for (index, pattern) in patterns.iter().enumerate() {
        let trimmed = pattern.trim();
        if trimmed.is_empty() || trimmed == "*" {
            return Err(ConfigError::InvalidLicensePattern {
                location: format!("{location_prefix}[{index}]"),
                pattern: pattern.clone(),
            }
            .into());
        }
    }
    Ok(())
}

/// Merge CLI arguments with config file values.
///
/// Priority: CLI > config file > defaults. There is no environment-variable layer:
/// `uv-sbom` reads no environment variables during config resolution.
/// List fields (exclude_patterns, ignore_cves) are merged and deduplicated.
/// Scalar fields use CLI value if present, otherwise config value, otherwise default.
///
/// # Errors
/// Returns an error if `target_python` is set (via CLI or config) but does not parse
/// as a valid PEP 440 version.
pub fn merge_config(args: &Args, config: &Option<ConfigFile>) -> Result<MergedConfig> {
    let cfg = config.as_ref();

    // Validate config-file-only fields that delegate to domain value objects.
    // These run after validate_config (ignore_cves, license_policy.unknown),
    // preserving the original error priority order.
    validate_config_format(cfg.and_then(|c| c.format.as_deref()))?;
    validate_config_severity_threshold(cfg.and_then(|c| c.severity_threshold.as_deref()))?;
    validate_config_lang(cfg.and_then(|c| c.lang.as_deref()))?;
    validate_config_check_minimum_elements(cfg.and_then(|c| c.check_minimum_elements.as_deref()))?;

    let target_python = resolve_target_python(
        args.target_python.as_ref(),
        cfg.and_then(|c| c.target_python.as_ref()),
    )?;

    // Merge exclude_patterns: combine both sources, deduplicate
    let exclude_patterns =
        merge_string_lists(&args.exclude, &cfg.and_then(|c| c.exclude_packages.clone()));

    // Merge ignore_cves: combine both sources, deduplicate by ID
    let cli_ignore_cves: Vec<IgnoreCve> = args
        .ignore_cve
        .iter()
        .map(|id| IgnoreCve {
            id: id.clone(),
            reason: None,
        })
        .collect();
    let ignore_cves = merge_ignore_cves(&cli_ignore_cves, &cfg.and_then(|c| c.ignore_cves.clone()));

    let format = resolve_format(args.format, cfg.and_then(|c| c.format.as_deref()));
    let check_cve = resolve_check_cve(args.no_check_cve, cfg.and_then(|c| c.check_cve));
    let severity_threshold = resolve_severity_threshold(
        args.severity_threshold,
        cfg.and_then(|c| c.severity_threshold.as_deref()),
    );
    let cvss_threshold =
        resolve_cvss_threshold(args.cvss_threshold, cfg.and_then(|c| c.cvss_threshold));
    let check_license = resolve_flag(args.check_license, cfg.and_then(|c| c.check_license));
    validate_license_patterns(&args.license_allow, "--license-allow")?;
    validate_license_patterns(&args.license_deny, "--license-deny")?;
    if let Some(lp) = cfg.and_then(|c| c.license_policy.as_ref()) {
        if let Some(allow) = lp.allow.as_deref() {
            validate_license_patterns(allow, "license_policy.allow")?;
        }
        if let Some(deny) = lp.deny.as_deref() {
            validate_license_patterns(deny, "license_policy.deny")?;
        }
    }
    let license_policy = resolve_license_policy(
        check_license,
        &args.license_allow,
        &args.license_deny,
        cfg.and_then(|c| c.license_policy.as_ref()),
    );
    // suggest_fix triggers external command execution (uv lock), so it is
    // never activated by the config file alone — CLI --suggest-fix is required.
    // Flag when the config sets it but the CLI does not; the caller emits the
    // localized warning after locale resolution (#1297).
    let suggest_fix = args.suggest_fix;
    let suggest_fix_config_ignored =
        !args.suggest_fix && cfg.and_then(|c| c.suggest_fix) == Some(true);
    let check_abandoned = resolve_flag(args.check_abandoned, cfg.and_then(|c| c.check_abandoned));
    let check_yanked = resolve_flag(args.check_yanked, cfg.and_then(|c| c.check_yanked));
    let check_fresh_releases = resolve_flag(
        args.check_fresh_releases,
        cfg.and_then(|c| c.check_fresh_releases),
    );
    let fresh_release_days = resolve_fresh_release_days(
        args.fresh_release_days,
        cfg.and_then(|c| c.fresh_release_days),
    );
    let check_non_pypi = resolve_flag(args.check_non_pypi, cfg.and_then(|c| c.check_non_pypi));
    let check_exploitability = resolve_flag(
        args.check_exploitability,
        cfg.and_then(|c| c.check_exploitability),
    );
    let abandoned_threshold_days = resolve_abandoned_threshold_days(
        args.abandoned_threshold_days,
        cfg.and_then(|c| c.abandoned_threshold_days),
    );
    let exclude_groups = resolve_exclude_groups(
        &args.exclude_groups,
        cfg.and_then(|c| c.exclude_groups.as_deref()),
    );
    let baseline_file = resolve_baseline_file(
        args.baseline.as_ref(),
        cfg.and_then(|c| c.baseline_file.as_ref()),
    );
    let check_minimum_elements = resolve_check_minimum_elements(
        args.check_minimum_elements.as_deref(),
        cfg.and_then(|c| c.check_minimum_elements.as_deref()),
    );

    Ok(MergedConfig {
        format,
        exclude_patterns,
        check_cve,
        severity_threshold,
        cvss_threshold,
        ignore_cves,
        check_license,
        license_policy,
        suggest_fix,
        suggest_fix_config_ignored,
        check_abandoned,
        abandoned_threshold_days,
        check_yanked,
        check_fresh_releases,
        fresh_release_days,
        check_non_pypi,
        check_exploitability,
        exclude_groups,
        target_python,
        baseline_file,
        check_minimum_elements,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sbom_generation::domain::license_policy::UnknownLicenseHandling;
    use clap::Parser;

    // --- merge_config tests ---

    #[test]
    fn test_merge_config_no_config_file() {
        let args = Args::parse_from(["uv-sbom"]);
        let result = merge_config(&args, &None).unwrap();
        assert_eq!(result.format, OutputFormat::Json);
        assert!(result.exclude_patterns.is_empty());
        assert!(result.check_cve); // CVE check is enabled by default
        assert!(result.severity_threshold.is_none());
        assert!(result.cvss_threshold.is_none());
        assert!(result.ignore_cves.is_empty());
        assert!(!result.check_abandoned);
        assert_eq!(result.abandoned_threshold_days, 730);
    }

    #[test]
    fn test_merge_config_config_provides_defaults() {
        let args = Args::parse_from(["uv-sbom"]);
        let config = Some(ConfigFile {
            format: Some("markdown".to_string()),
            exclude_packages: Some(vec!["pkg-a".to_string()]),
            check_cve: Some(true),
            severity_threshold: Some("high".to_string()),
            cvss_threshold: Some(7.0),
            ignore_cves: Some(vec![IgnoreCve {
                id: "CVE-2024-1".to_string(),
                reason: Some("not applicable".to_string()),
            }]),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert_eq!(result.format, OutputFormat::Markdown);
        assert_eq!(result.exclude_patterns, vec!["pkg-a"]);
        assert!(result.check_cve);
        assert_eq!(result.severity_threshold, Some(Severity::High));
        assert_eq!(result.cvss_threshold, Some(7.0));
        assert_eq!(result.ignore_cves.len(), 1);
        assert_eq!(result.ignore_cves[0].id, "CVE-2024-1");
        assert!(!result.check_abandoned);
        assert_eq!(result.abandoned_threshold_days, 730);
    }

    #[test]
    fn test_merge_config_cli_overrides_format() {
        let args = Args::parse_from(["uv-sbom", "--format", "markdown"]);
        let config = Some(ConfigFile {
            format: Some("json".to_string()),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert_eq!(result.format, OutputFormat::Markdown);
    }

    #[test]
    fn test_merge_config_no_check_cve_cli_flag() {
        let args = Args::parse_from(["uv-sbom", "--no-check-cve"]);
        let config = Some(ConfigFile {
            check_cve: Some(true),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert!(!result.check_cve);
    }

    #[test]
    fn test_merge_config_no_check_cve_overrides_config() {
        // CLI opt-out wins over config.check_cve = Some(true)
        let args = Args::parse_from(["uv-sbom", "--no-check-cve"]);
        let config = Some(ConfigFile {
            check_cve: Some(true),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert!(!result.check_cve);
    }

    #[test]
    fn test_merge_config_check_cve_from_config() {
        let args = Args::parse_from(["uv-sbom"]);
        let config = Some(ConfigFile {
            check_cve: Some(true),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert!(result.check_cve);
    }

    #[test]
    fn test_merge_config_exclude_patterns_merged() {
        let args = Args::parse_from(["uv-sbom", "-e", "cli-pkg"]);
        let config = Some(ConfigFile {
            exclude_packages: Some(vec!["config-pkg".to_string(), "cli-pkg".to_string()]),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert_eq!(result.exclude_patterns, vec!["cli-pkg", "config-pkg"]);
    }

    #[test]
    fn test_merge_config_ignore_cves_merged() {
        let args = Args::parse_from(["uv-sbom", "-i", "CVE-2024-1"]);
        let config = Some(ConfigFile {
            ignore_cves: Some(vec![
                IgnoreCve {
                    id: "CVE-2024-1".to_string(),
                    reason: Some("config reason".to_string()),
                },
                IgnoreCve {
                    id: "CVE-2024-2".to_string(),
                    reason: None,
                },
            ]),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert_eq!(result.ignore_cves.len(), 2);
        // CLI entry takes precedence (no reason)
        assert_eq!(result.ignore_cves[0].id, "CVE-2024-1");
        assert!(result.ignore_cves[0].reason.is_none());
        assert_eq!(result.ignore_cves[1].id, "CVE-2024-2");
    }

    #[test]
    fn test_merge_config_severity_threshold_cli_wins() {
        let args = Args::parse_from(["uv-sbom", "--severity-threshold", "critical"]);
        let config = Some(ConfigFile {
            severity_threshold: Some("low".to_string()),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert_eq!(result.severity_threshold, Some(Severity::Critical));
    }

    #[test]
    fn test_merge_config_severity_threshold_from_config() {
        let args = Args::parse_from(["uv-sbom"]);
        let config = Some(ConfigFile {
            severity_threshold: Some("medium".to_string()),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert_eq!(result.severity_threshold, Some(Severity::Medium));
    }

    #[test]
    fn test_merge_config_cvss_threshold_cli_wins() {
        let args = Args::parse_from(["uv-sbom", "--cvss-threshold", "8.5"]);
        let config = Some(ConfigFile {
            cvss_threshold: Some(5.0),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert_eq!(result.cvss_threshold, Some(8.5));
    }

    #[test]
    fn test_merge_config_cvss_threshold_from_config() {
        let args = Args::parse_from(["uv-sbom"]);
        let config = Some(ConfigFile {
            cvss_threshold: Some(6.0),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert_eq!(result.cvss_threshold, Some(6.0));
    }

    // --- format edge case: explicit CLI value vs config ---
    // `--format` has no clap default (#968), so an explicit `--format json` is
    // distinguishable from "no flag" and wins over the config file.

    #[test]
    fn test_merge_config_format_explicit_json_cli_wins_over_config() {
        let args = Args::parse_from(["uv-sbom", "--format", "json"]);
        let config = Some(ConfigFile {
            format: Some("markdown".to_string()),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert_eq!(result.format, OutputFormat::Json);
    }

    #[test]
    fn test_merge_config_rejects_invalid_config_format() {
        let args = Args::parse_from(["uv-sbom"]);
        let config = Some(ConfigFile {
            format: Some("xml".to_string()),
            ..Default::default()
        });
        let result = merge_config(&args, &config);
        assert!(result.is_err());
        let err = result.unwrap_err();
        let config_err = err.downcast_ref::<crate::config::ConfigError>().unwrap();
        assert!(matches!(
            config_err,
            crate::config::ConfigError::InvalidFormat { value } if value == "xml"
        ));
    }

    #[test]
    fn test_merge_config_rejects_invalid_config_severity_threshold() {
        let args = Args::parse_from(["uv-sbom"]);
        let config = Some(ConfigFile {
            severity_threshold: Some("HIHG".to_string()),
            ..Default::default()
        });
        let result = merge_config(&args, &config);
        assert!(result.is_err());
        let err = result.unwrap_err();
        let config_err = err.downcast_ref::<crate::config::ConfigError>().unwrap();
        assert!(matches!(
            config_err,
            crate::config::ConfigError::InvalidSeverityThreshold { value } if value == "HIHG"
        ));
    }

    #[test]
    fn test_merge_config_rejects_invalid_config_lang() {
        let args = Args::parse_from(["uv-sbom"]);
        let config = Some(ConfigFile {
            lang: Some("fr".to_string()),
            ..Default::default()
        });
        let result = merge_config(&args, &config);
        assert!(result.is_err());
        let err = result.unwrap_err();
        let config_err = err.downcast_ref::<crate::config::ConfigError>().unwrap();
        assert!(matches!(
            config_err,
            crate::config::ConfigError::InvalidLang { value } if value == "fr"
        ));
    }

    #[test]
    fn test_merge_config_accepts_valid_config_lang() {
        let args = Args::parse_from(["uv-sbom"]);
        let config = Some(ConfigFile {
            lang: Some("ja".to_string()),
            ..Default::default()
        });
        let result = merge_config(&args, &config);
        assert!(result.is_ok());
    }

    // --- early-return branch (no config file) coverage for fields not yet exercised ---

    #[test]
    fn test_merge_config_no_config_file_severity_threshold_from_cli() {
        let args = Args::parse_from(["uv-sbom", "--severity-threshold", "high"]);
        let result = merge_config(&args, &None).unwrap();
        assert_eq!(result.severity_threshold, Some(Severity::High));
    }

    #[test]
    fn test_merge_config_no_config_file_cvss_threshold_from_cli() {
        let args = Args::parse_from(["uv-sbom", "--cvss-threshold", "9.0"]);
        let result = merge_config(&args, &None).unwrap();
        assert_eq!(result.cvss_threshold, Some(9.0));
    }

    #[test]
    fn test_merge_config_no_config_file_suggest_fix_from_cli() {
        let args = Args::parse_from(["uv-sbom", "--suggest-fix"]);
        let result = merge_config(&args, &None).unwrap();
        assert!(result.suggest_fix);
    }

    // --- license_policy merge tests (check_license / license_policy) ---

    #[test]
    fn test_merge_config_check_license_default_false_no_policy() {
        let args = Args::parse_from(["uv-sbom"]);
        let config = Some(ConfigFile::default());
        let result = merge_config(&args, &config).unwrap();
        assert!(!result.check_license);
        assert!(result.license_policy.is_none());
    }

    #[test]
    fn test_merge_config_check_license_cli_flag_no_lists_empty_policy() {
        // --check-license alone (no allow/deny) → Some(empty policy), Warn handling
        let args = Args::parse_from(["uv-sbom", "--check-license"]);
        let config = Some(ConfigFile::default());
        let result = merge_config(&args, &config).unwrap();
        assert!(result.check_license);
        let policy = result.license_policy.expect("policy should be Some");
        assert!(policy.allow.is_empty());
        assert!(policy.deny.is_empty());
        assert_eq!(policy.unknown, UnknownLicenseHandling::Warn);
    }

    #[test]
    fn test_merge_config_check_license_from_config_true_uses_config_policy() {
        // check_license enabled via config only; config supplies allow/deny/unknown
        let args = Args::parse_from(["uv-sbom"]);
        let config = Some(ConfigFile {
            check_license: Some(true),
            license_policy: Some(crate::config::LicensePolicyConfig {
                allow: Some(vec!["MIT".to_string()]),
                deny: Some(vec!["GPL-3.0".to_string()]),
                unknown: Some("deny".to_string()),
            }),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert!(result.check_license);
        let policy = result.license_policy.expect("policy should be Some");
        assert_eq!(policy.allow.len(), 1);
        assert_eq!(policy.allow[0].as_str(), "MIT");
        assert_eq!(policy.deny.len(), 1);
        assert_eq!(policy.deny[0].as_str(), "GPL-3.0");
        assert_eq!(policy.unknown, UnknownLicenseHandling::Deny);
    }

    #[test]
    fn test_merge_config_check_license_config_unknown_allow() {
        let args = Args::parse_from(["uv-sbom"]);
        let config = Some(ConfigFile {
            check_license: Some(true),
            license_policy: Some(crate::config::LicensePolicyConfig {
                allow: None,
                deny: None,
                unknown: Some("allow".to_string()),
            }),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        let policy = result.license_policy.expect("policy should be Some");
        assert_eq!(policy.unknown, UnknownLicenseHandling::Allow);
    }

    #[test]
    fn test_merge_config_check_license_cli_lists_override_config_lists_keep_unknown() {
        // CLI --license-allow/--license-deny provided → CLI lists replace the config
        // lists, but the config's unknown handling is kept (#1279).
        let args = Args::parse_from([
            "uv-sbom",
            "--check-license",
            "--license-allow",
            "Apache-2.0",
        ]);
        let config = Some(ConfigFile {
            check_license: Some(true),
            license_policy: Some(crate::config::LicensePolicyConfig {
                allow: Some(vec!["MIT".to_string()]),
                deny: Some(vec!["GPL-3.0".to_string()]),
                unknown: Some("deny".to_string()),
            }),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        let policy = result.license_policy.expect("policy should be Some");
        assert_eq!(policy.allow.len(), 1);
        assert_eq!(policy.allow[0].as_str(), "Apache-2.0");
        assert!(policy.deny.is_empty());
        // Config `unknown: deny` survives the CLI list override (#1279)
        assert_eq!(policy.unknown, UnknownLicenseHandling::Deny);
    }

    #[test]
    fn test_merge_config_check_license_cli_flag_enables_even_when_config_false() {
        // config.check_license = false, but CLI --check-license wins (OR semantics)
        let args = Args::parse_from(["uv-sbom", "--check-license", "--license-deny", "GPL-3.0"]);
        let config = Some(ConfigFile {
            check_license: Some(false),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert!(result.check_license);
        let policy = result.license_policy.expect("policy should be Some");
        assert_eq!(policy.deny.len(), 1);
    }

    #[test]
    fn test_merge_config_no_config_file_check_license_cli_only_policy() {
        // Early-return branch: no config file, CLI supplies check_license + lists
        let args = Args::parse_from(["uv-sbom", "--check-license", "--license-allow", "MIT"]);
        let result = merge_config(&args, &None).unwrap();
        assert!(result.check_license);
        let policy = result.license_policy.expect("policy should be Some");
        assert_eq!(policy.allow.len(), 1);
        assert_eq!(policy.allow[0].as_str(), "MIT");
    }

    #[test]
    fn test_merge_config_no_config_file_check_license_cli_flag_only_empty_policy() {
        // Early-return branch: no config file, --check-license alone → empty policy
        let args = Args::parse_from(["uv-sbom", "--check-license"]);
        let result = merge_config(&args, &None).unwrap();
        assert!(result.check_license);
        let policy = result.license_policy.expect("policy should be Some");
        assert!(policy.allow.is_empty());
        assert!(policy.deny.is_empty());
    }

    #[test]
    fn test_merge_config_no_config_file_check_license_false_no_policy() {
        // Early-return branch: no config file, no --check-license → None
        let args = Args::parse_from(["uv-sbom"]);
        let result = merge_config(&args, &None).unwrap();
        assert!(!result.check_license);
        assert!(result.license_policy.is_none());
    }

    // --- suggest_fix merge tests ---

    #[test]
    fn test_merge_config_suggest_fix_from_config_ignored() {
        // suggest_fix: true in config, no CLI flag → ignored (CLI-only flag)
        let args = Args::parse_from(["uv-sbom"]);
        let config = Some(ConfigFile {
            suggest_fix: Some(true),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert!(!result.suggest_fix);
        assert!(result.suggest_fix_config_ignored);
    }

    #[test]
    fn test_merge_config_suggest_fix_cli_flag() {
        // --suggest-fix CLI flag → merged value is true regardless of config
        let args = Args::parse_from(["uv-sbom", "--suggest-fix"]);
        let config = Some(ConfigFile {
            suggest_fix: Some(true),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert!(result.suggest_fix);
        assert!(!result.suggest_fix_config_ignored);
    }

    #[test]
    fn test_merge_config_suggest_fix_cli_ignores_config_false() {
        // --suggest-fix CLI flag → true even when config says false
        let args = Args::parse_from(["uv-sbom", "--suggest-fix"]);
        let config = Some(ConfigFile {
            suggest_fix: Some(false),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert!(result.suggest_fix);
        assert!(!result.suggest_fix_config_ignored);
    }

    #[test]
    fn test_merge_config_suggest_fix_default_false() {
        // No CLI flag, no config → default false
        let args = Args::parse_from(["uv-sbom"]);
        let config = Some(ConfigFile {
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert!(!result.suggest_fix);
        assert!(!result.suggest_fix_config_ignored);
    }

    // --- check_fresh_releases / fresh_release_days merge tests ---

    #[test]
    fn test_merge_config_check_fresh_releases_default() {
        // No CLI flag, no config → check disabled, threshold 7
        let args = Args::parse_from(["uv-sbom"]);
        let result = merge_config(&args, &None).unwrap();
        assert!(!result.check_fresh_releases);
        assert_eq!(result.fresh_release_days, 7);
    }

    #[test]
    fn test_merge_config_check_fresh_releases_cli_flag_uses_default_days() {
        let args = Args::parse_from(["uv-sbom", "--check-fresh-releases"]);
        let result = merge_config(&args, &Some(ConfigFile::default())).unwrap();
        assert!(result.check_fresh_releases);
        assert_eq!(result.fresh_release_days, 7);
    }

    #[test]
    fn test_merge_config_check_fresh_releases_cli_days() {
        let args = Args::parse_from([
            "uv-sbom",
            "--check-fresh-releases",
            "--fresh-release-days",
            "3",
        ]);
        let result = merge_config(&args, &None).unwrap();
        assert!(result.check_fresh_releases);
        assert_eq!(result.fresh_release_days, 3);
    }

    #[test]
    fn test_merge_config_check_fresh_releases_from_config() {
        let args = Args::parse_from(["uv-sbom"]);
        let config = Some(ConfigFile {
            check_fresh_releases: Some(true),
            fresh_release_days: Some(14),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert!(result.check_fresh_releases);
        assert_eq!(result.fresh_release_days, 14);
    }

    #[test]
    fn test_merge_config_fresh_release_days_cli_wins_over_config() {
        let args = Args::parse_from([
            "uv-sbom",
            "--check-fresh-releases",
            "--fresh-release-days",
            "3",
        ]);
        let config = Some(ConfigFile {
            check_fresh_releases: Some(false),
            fresh_release_days: Some(14),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert!(result.check_fresh_releases);
        assert_eq!(result.fresh_release_days, 3);
    }

    // --- check_abandoned / abandoned_threshold_days merge tests ---

    #[test]
    fn test_merge_config_check_abandoned_default_false() {
        // No CLI flag, no config → defaults: check_abandoned=false, threshold=730
        let args = Args::parse_from(["uv-sbom"]);
        let config = Some(ConfigFile {
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert!(!result.check_abandoned);
        assert_eq!(result.abandoned_threshold_days, 730);
    }

    #[test]
    fn test_merge_config_check_abandoned_from_config() {
        // config: true, no CLI flag → check_abandoned=true
        let args = Args::parse_from(["uv-sbom"]);
        let config = Some(ConfigFile {
            check_abandoned: Some(true),
            abandoned_threshold_days: Some(365),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert!(result.check_abandoned);
        assert_eq!(result.abandoned_threshold_days, 365);
    }

    #[test]
    fn test_merge_config_check_abandoned_cli_flag() {
        // CLI: --check-abandoned, no config → check_abandoned=true, threshold=730 (default)
        let args = Args::parse_from(["uv-sbom", "--check-abandoned"]);
        let config = Some(ConfigFile {
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert!(result.check_abandoned);
        assert_eq!(result.abandoned_threshold_days, 730);
    }

    #[test]
    fn test_merge_config_check_abandoned_cli_wins_over_config_false() {
        // CLI flag + config: false → CLI wins, check_abandoned=true
        let args = Args::parse_from(["uv-sbom", "--check-abandoned"]);
        let config = Some(ConfigFile {
            check_abandoned: Some(false),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert!(result.check_abandoned);
    }

    #[test]
    fn test_merge_config_abandoned_threshold_from_config() {
        // config: 365, no explicit CLI → uses config value
        let args = Args::parse_from(["uv-sbom"]);
        let config = Some(ConfigFile {
            abandoned_threshold_days: Some(365),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert_eq!(result.abandoned_threshold_days, 365);
    }

    #[test]
    fn test_merge_config_abandoned_threshold_cli_wins() {
        // CLI: --abandoned-threshold-days 90 + config: 365 → CLI wins (Some(90) overrides config)
        let args = Args::parse_from([
            "uv-sbom",
            "--check-abandoned",
            "--abandoned-threshold-days",
            "90",
        ]);
        let config = Some(ConfigFile {
            check_abandoned: Some(true),
            abandoned_threshold_days: Some(365),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert_eq!(result.abandoned_threshold_days, 90);
    }

    #[test]
    fn test_merge_config_abandoned_threshold_default_when_neither() {
        // No CLI, no config → default 730
        let args = Args::parse_from(["uv-sbom"]);
        let result = merge_config(&args, &None).unwrap();
        assert_eq!(result.abandoned_threshold_days, 730);
    }

    #[test]
    fn test_merge_config_no_config_file_uses_cli_abandoned() {
        // No config file; exercises the early-return branch
        let args = Args::parse_from([
            "uv-sbom",
            "--check-abandoned",
            "--abandoned-threshold-days",
            "180",
        ]);
        let result = merge_config(&args, &None).unwrap();
        assert!(result.check_abandoned);
        assert_eq!(result.abandoned_threshold_days, 180);
    }

    // --- exclude_groups merge tests ---

    #[test]
    fn test_merge_config_exclude_groups_default_empty() {
        // No CLI flag, no config → exclude_groups is empty
        let args = Args::parse_from(["uv-sbom"]);
        let config = Some(ConfigFile {
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert!(result.exclude_groups.is_empty());
    }

    #[test]
    fn test_merge_config_exclude_groups_from_cli() {
        // --exclude-groups dev,test → populated from CLI
        let args = Args::parse_from(["uv-sbom", "--exclude-groups", "dev,test"]);
        let config = Some(ConfigFile {
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert_eq!(result.exclude_groups, vec!["dev", "test"]);
    }

    #[test]
    fn test_merge_config_exclude_groups_from_config() {
        // No CLI flag, config provides exclude_groups
        let args = Args::parse_from(["uv-sbom"]);
        let config = Some(ConfigFile {
            exclude_groups: Some(vec!["dev".to_string(), "lint".to_string()]),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert_eq!(result.exclude_groups, vec!["dev", "lint"]);
    }

    #[test]
    fn test_merge_config_exclude_groups_cli_overrides_config() {
        // CLI wins entirely — does NOT merge with config (unlike exclude_patterns)
        let args = Args::parse_from(["uv-sbom", "--exclude-groups", "dev"]);
        let config = Some(ConfigFile {
            exclude_groups: Some(vec!["lint".to_string()]),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert_eq!(result.exclude_groups, vec!["dev"]);
        assert!(!result.exclude_groups.contains(&"lint".to_string()));
    }

    #[test]
    fn test_merge_config_no_config_file_exclude_groups() {
        // No config file; exercises the early-return branch with --exclude-groups
        let args = Args::parse_from(["uv-sbom", "--exclude-groups", "dev,test,lint"]);
        let result = merge_config(&args, &None).unwrap();
        assert_eq!(result.exclude_groups, vec!["dev", "test", "lint"]);
    }

    #[test]
    fn test_merge_config_no_config_file_exclude_groups_default_empty() {
        // No CLI, no config file → empty (early-return branch)
        let args = Args::parse_from(["uv-sbom"]);
        let result = merge_config(&args, &None).unwrap();
        assert!(result.exclude_groups.is_empty());
    }

    // --- check_non_pypi merge tests ---

    #[test]
    fn test_merge_config_check_non_pypi_default_false() {
        // No CLI flag, no config → default false
        let args = Args::parse_from(["uv-sbom"]);
        let config = Some(ConfigFile {
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert!(!result.check_non_pypi);
    }

    #[test]
    fn test_merge_config_check_non_pypi_from_config_true() {
        // config: true, no CLI flag → check_non_pypi=true
        let args = Args::parse_from(["uv-sbom"]);
        let config = Some(ConfigFile {
            check_non_pypi: Some(true),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert!(result.check_non_pypi);
    }

    #[test]
    fn test_merge_config_check_non_pypi_cli_flag_true() {
        // CLI: --check-non-pypi, default config → check_non_pypi=true
        let args = Args::parse_from(["uv-sbom", "--check-non-pypi"]);
        let config = Some(ConfigFile {
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert!(result.check_non_pypi);
    }

    #[test]
    fn test_merge_config_check_non_pypi_cli_wins_over_config_false() {
        // CLI flag + config: false → CLI wins, check_non_pypi=true
        let args = Args::parse_from(["uv-sbom", "--check-non-pypi"]);
        let config = Some(ConfigFile {
            check_non_pypi: Some(false),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert!(result.check_non_pypi);
    }

    #[test]
    fn test_merge_config_no_config_file_check_non_pypi_cli_flag_true() {
        // No config file; exercises the early-return branch with --check-non-pypi
        let args = Args::parse_from(["uv-sbom", "--check-non-pypi"]);
        let result = merge_config(&args, &None).unwrap();
        assert!(result.check_non_pypi);
    }

    // --- target_python resolution/validation tests ---

    #[test]
    fn test_merge_config_target_python_default_none() {
        // No CLI flag, no config → None
        let args = Args::parse_from(["uv-sbom"]);
        let config = Some(ConfigFile {
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert!(result.target_python.is_none());
    }

    #[test]
    fn test_merge_config_target_python_no_config_file_default_none() {
        // No config file; exercises the early-return branch
        let args = Args::parse_from(["uv-sbom"]);
        let result = merge_config(&args, &None).unwrap();
        assert!(result.target_python.is_none());
    }

    #[test]
    fn test_merge_config_target_python_from_cli() {
        let args = Args::parse_from(["uv-sbom", "--target-python", "3.13"]);
        let config = Some(ConfigFile {
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert_eq!(result.target_python.as_deref(), Some("3.13"));
    }

    #[test]
    fn test_merge_config_target_python_no_config_file_from_cli() {
        // No config file; exercises the early-return branch with --target-python
        let args = Args::parse_from(["uv-sbom", "--target-python", "3.13.0"]);
        let result = merge_config(&args, &None).unwrap();
        assert_eq!(result.target_python.as_deref(), Some("3.13.0"));
    }

    #[test]
    fn test_merge_config_target_python_from_config() {
        // No CLI flag, config provides target_python
        let args = Args::parse_from(["uv-sbom"]);
        let config = Some(ConfigFile {
            target_python: Some("3.11".to_string()),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert_eq!(result.target_python.as_deref(), Some("3.11"));
    }

    #[test]
    fn test_merge_config_target_python_cli_overrides_config() {
        let args = Args::parse_from(["uv-sbom", "--target-python", "3.13"]);
        let config = Some(ConfigFile {
            target_python: Some("3.11".to_string()),
            ..Default::default()
        });
        let result = merge_config(&args, &config).unwrap();
        assert_eq!(result.target_python.as_deref(), Some("3.13"));
    }

    #[test]
    fn test_merge_config_target_python_valid_full_version() {
        let args = Args::parse_from(["uv-sbom", "--target-python", "3.13.0"]);
        let result = merge_config(&args, &None).unwrap();
        assert_eq!(result.target_python.as_deref(), Some("3.13.0"));
    }

    #[test]
    fn test_merge_config_target_python_invalid_cli_value_errors() {
        let args = Args::parse_from(["uv-sbom", "--target-python", "3.x"]);
        let result = merge_config(&args, &None);
        assert!(result.is_err());
        let err = format!("{}", result.unwrap_err());
        assert!(err.starts_with("Invalid Python version: '3.x': "));
        assert!(err.ends_with("Example: --target-python 3.13"));
    }

    #[test]
    fn test_merge_config_rejects_wildcard_cli_license_pattern() {
        let args = Args::parse_from(["uv-sbom", "--check-license", "--license-deny", "*"]);
        let result = merge_config(&args, &None);

        let err = result.expect_err("wildcard CLI license pattern must be rejected");
        assert!(
            err.to_string().contains("--license-deny"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_merge_config_target_python_invalid_config_only_value_errors() {
        // Config-file-only typo (no CLI flag) must be caught by the same code path.
        let args = Args::parse_from(["uv-sbom"]);
        let config = Some(ConfigFile {
            target_python: Some("3.x".to_string()),
            ..Default::default()
        });
        let result = merge_config(&args, &config);
        assert!(result.is_err());
        let err = format!("{}", result.unwrap_err());
        assert!(err.starts_with("Invalid Python version: '3.x': "));
        assert!(err.ends_with("Example: --target-python 3.13"));
    }
}
