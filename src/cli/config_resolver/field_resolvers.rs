use crate::application::dto::OutputFormat;
use crate::config::ConfigError;
use crate::i18n::Locale;
use crate::sbom_generation::domain::vulnerability::Severity;
use crate::sbom_generation::domain::MinimumElementsProfile;
use crate::shared::Result;
use pep440_rs::Version;
use std::str::FromStr;

/// Resolve `target_python` from CLI (highest priority) or config file, then validate
/// that the resolved value parses as a PEP 440 version. This is the single point where
/// CLI-supplied and config-file-supplied values converge, so it catches typos from
/// either source with one code path, before any network calls are made.
///
/// # Errors
/// Returns an error if the resolved value does not parse as a valid PEP 440 version.
pub(super) fn resolve_target_python(
    cli: Option<&String>,
    config: Option<&String>,
) -> Result<Option<String>> {
    let resolved = cli.or(config).cloned();
    if let Some(ref version) = resolved {
        Version::from_str(version).map_err(|e| {
            anyhow::anyhow!(
                "Invalid Python version: '{}': {}. Example: --target-python 3.13",
                version,
                e
            )
        })?;
    }
    Ok(resolved)
}

/// Resolve a boolean opt-in flag: CLI flag wins if set, otherwise the config value
/// (defaulting to `false` if the config doesn't specify it).
///
/// Shared by `check_license`, `suggest_fix`, `check_abandoned`, and `check_non_pypi`,
/// which all follow this exact `cli || config.unwrap_or(false)` shape.
pub(super) fn resolve_flag(cli_flag: bool, config_value: Option<bool>) -> bool {
    cli_flag || config_value.unwrap_or(false)
}

/// Validates that a config-file `format` value is parseable as `OutputFormat`.
///
/// Returns `Ok(())` when the value is `None` (absent from config) or parses
/// successfully. Returns `Err(ConfigError::InvalidFormat)` otherwise.
/// Called from `merge_config` before `resolve_format`, so an invalid config
/// value surfaces as a typed `ConfigError` rather than silently falling back
/// to the default.
pub(super) fn validate_config_format(
    config_value: Option<&str>,
) -> std::result::Result<(), ConfigError> {
    if let Some(value) = config_value {
        value
            .parse::<OutputFormat>()
            .map_err(|_| ConfigError::InvalidFormat {
                value: value.to_string(),
            })?;
    }
    Ok(())
}

/// Resolve `format`: CLI > config > default (json).
///
/// `--format` has no clap default (#968), so `cli` is `None` exactly when the
/// user passed no `--format` flag, and an explicit `--format json` wins over a
/// config value. Config values are validated by `validate_config_format` before
/// this function is called; the `.ok()` fallback is kept as a safety net.
/// Incident mode does not use this resolver: it never reads the config `format`.
pub(super) fn resolve_format(cli: Option<OutputFormat>, config: Option<&str>) -> OutputFormat {
    cli.or_else(|| config.and_then(|c| c.parse::<OutputFormat>().ok()))
        .unwrap_or(OutputFormat::Json)
}

/// Resolve `check_cve`: CLI opt-out (`--no-check-cve`) takes highest priority;
/// otherwise use the config value (default `true`).
pub(super) fn resolve_check_cve(cli_opt_out: bool, config: Option<bool>) -> bool {
    if cli_opt_out {
        false
    } else {
        config.unwrap_or(true)
    }
}

/// Validates that a config-file `severity_threshold` value matches a
/// `Severity` variant used for threshold filtering.
///
/// Returns `Ok(())` when the value is `None` (absent from config) or matches
/// a known variant. Returns `Err(ConfigError::InvalidSeverityThreshold)`
/// otherwise. Called from `merge_config` before `resolve_severity_threshold`.
pub(super) fn validate_config_severity_threshold(
    config_value: Option<&str>,
) -> std::result::Result<(), ConfigError> {
    if let Some(value) = config_value {
        if resolve_severity_threshold(None, Some(value)).is_none() {
            return Err(ConfigError::InvalidSeverityThreshold {
                value: value.to_string(),
            });
        }
    }
    Ok(())
}

/// Resolve `severity_threshold`: CLI > config > `None`.
///
/// Config values are validated by `validate_config_severity_threshold` before
/// this function is called; the `_ => None` fallback is kept as a safety net.
pub(super) fn resolve_severity_threshold(
    cli: Option<Severity>,
    config: Option<&str>,
) -> Option<Severity> {
    cli.or_else(|| {
        config.and_then(|s| match s.to_lowercase().as_str() {
            "low" => Some(Severity::Low),
            "medium" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" => Some(Severity::Critical),
            _ => None,
        })
    })
}

/// Resolve `cvss_threshold`: CLI > config > `None`.
pub(super) fn resolve_cvss_threshold(cli: Option<f32>, config: Option<f64>) -> Option<f32> {
    cli.or(config.map(|v| v as f32))
}

/// Default inactivity threshold (in days) for abandoned-package detection when
/// neither CLI nor config specifies one.
pub(super) const DEFAULT_ABANDONED_THRESHOLD_DAYS: u64 = 730;

/// Resolve `abandoned_threshold_days`: CLI > config > default.
///
/// `cli` is `None` when the flag was not passed and `Some` when the user explicitly
/// provided a value, cleanly expressing "not provided" vs. "provided."
pub(super) fn resolve_abandoned_threshold_days(cli: Option<u64>, config: Option<u64>) -> u64 {
    cli.or(config).unwrap_or(DEFAULT_ABANDONED_THRESHOLD_DAYS)
}

/// Default age threshold (in days) for fresh-release detection when neither CLI
/// nor config specifies one.
pub(super) const DEFAULT_FRESH_RELEASE_DAYS: u64 = 7;

/// Resolve `fresh_release_days`: CLI > config > default.
pub(super) fn resolve_fresh_release_days(cli: Option<u64>, config: Option<u64>) -> u64 {
    cli.or(config).unwrap_or(DEFAULT_FRESH_RELEASE_DAYS)
}

/// Resolve `baseline_file`: CLI > config > `None`.
pub(super) fn resolve_baseline_file(
    cli: Option<&String>,
    config: Option<&String>,
) -> Option<String> {
    cli.or(config).cloned()
}

/// Validates that a config-file `lang` value is a known locale code.
///
/// Returns `Ok(())` when the value is `None` (absent from config) or matches
/// a known locale. Returns `Err(ConfigError::InvalidLang)` otherwise.
/// Called from `merge_config` before `resolve_lang`, so an invalid config
/// value surfaces as a typed `ConfigError` rather than silently falling back
/// to the default.
pub(super) fn validate_config_lang(
    config_value: Option<&str>,
) -> std::result::Result<(), ConfigError> {
    if let Some(value) = config_value {
        if Locale::from_str(value).is_none() {
            return Err(ConfigError::InvalidLang {
                value: value.to_string(),
            });
        }
    }
    Ok(())
}

/// Resolve `lang`: CLI > config > default (en).
///
/// `cli` is `None` when the user passed no `--lang` flag and `Some` when they
/// explicitly chose a locale. Config values are validated by
/// `validate_config_lang` before this function is called; the safety-net
/// fallback is kept for defence-in-depth.
pub fn resolve_lang(cli: Option<Locale>, config: Option<&str>) -> Locale {
    cli.or_else(|| config.and_then(Locale::from_str))
        .unwrap_or(Locale::En)
}

/// Validates that a config-file `check_minimum_elements` value matches a known
/// `MinimumElementsProfile` variant.
///
/// Returns `Ok(())` when the value is `None` (absent from config) or matches
/// a known variant. Returns `Err(ConfigError::InvalidCheckMinimumElements)`
/// otherwise. Called from `merge_config` before `resolve_check_minimum_elements`.
pub(super) fn validate_config_check_minimum_elements(
    config_value: Option<&str>,
) -> std::result::Result<(), ConfigError> {
    if let Some(value) = config_value {
        if MinimumElementsProfile::from_str(value).is_none() {
            return Err(ConfigError::InvalidCheckMinimumElements {
                value: value.to_string(),
            });
        }
    }
    Ok(())
}

/// Resolve `check_minimum_elements`: CLI > config > `None`.
///
/// Config values are validated by `validate_config_check_minimum_elements`
/// before this function is called; the `None` fallback from `from_str` is
/// kept as a safety net.
pub(super) fn resolve_check_minimum_elements(
    cli: Option<&str>,
    config: Option<&str>,
) -> Option<MinimumElementsProfile> {
    cli.or(config).and_then(MinimumElementsProfile::from_str)
}

/// Resolve `exclude_groups`: CLI overrides config entirely (not merged/deduplicated
/// like `exclude_patterns`).
///
/// `--production-only` is resolved in `main.rs` after lockfile I/O; when it is set,
/// `cli` is guaranteed empty by clap's `conflicts_with`, so this resolves to the
/// config value or empty.
pub(super) fn resolve_exclude_groups(cli: &[String], config: Option<&[String]>) -> Vec<String> {
    if !cli.is_empty() {
        cli.to_vec()
    } else {
        config.map(<[String]>::to_vec).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- resolve_target_python ---

    #[test]
    fn test_resolve_target_python_none() {
        let result = resolve_target_python(None, None).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_resolve_target_python_from_cli() {
        let cli = "3.13".to_string();
        let result = resolve_target_python(Some(&cli), None).unwrap();
        assert_eq!(result.as_deref(), Some("3.13"));
    }

    #[test]
    fn test_resolve_target_python_from_config() {
        let config = "3.11".to_string();
        let result = resolve_target_python(None, Some(&config)).unwrap();
        assert_eq!(result.as_deref(), Some("3.11"));
    }

    #[test]
    fn test_resolve_target_python_cli_wins_over_config() {
        let cli = "3.13".to_string();
        let config = "3.11".to_string();
        let result = resolve_target_python(Some(&cli), Some(&config)).unwrap();
        assert_eq!(result.as_deref(), Some("3.13"));
    }

    #[test]
    fn test_resolve_target_python_invalid_value_errors() {
        let cli = "3.x".to_string();
        let result = resolve_target_python(Some(&cli), None);
        assert!(result.is_err());
        let err = format!("{}", result.unwrap_err());
        assert!(err.starts_with("Invalid Python version: '3.x': "));
        assert!(err.ends_with("Example: --target-python 3.13"));
    }

    // --- resolve_flag ---

    #[test]
    fn test_resolve_flag_cli_true() {
        assert!(resolve_flag(true, None));
        assert!(resolve_flag(true, Some(false)));
    }

    #[test]
    fn test_resolve_flag_config_true() {
        assert!(resolve_flag(false, Some(true)));
    }

    #[test]
    fn test_resolve_flag_both_false_or_absent() {
        assert!(!resolve_flag(false, None));
        assert!(!resolve_flag(false, Some(false)));
    }

    // --- resolve_format ---

    #[test]
    fn test_resolve_format_no_cli_no_config_defaults_to_json() {
        // Default stays Json until v5.0.0 (#1071); #1070 only warns.
        assert_eq!(resolve_format(None, None), OutputFormat::Json);
    }

    #[test]
    fn test_resolve_format_no_cli_uses_config() {
        assert_eq!(
            resolve_format(None, Some("markdown")),
            OutputFormat::Markdown
        );
    }

    #[test]
    fn test_resolve_format_cli_json_wins_over_config() {
        assert_eq!(
            resolve_format(Some(OutputFormat::Json), Some("markdown")),
            OutputFormat::Json
        );
    }

    #[test]
    fn test_resolve_format_cli_markdown_wins_over_config() {
        assert_eq!(
            resolve_format(Some(OutputFormat::Markdown), Some("json")),
            OutputFormat::Markdown
        );
    }

    #[test]
    fn test_resolve_format_cli_without_config() {
        assert_eq!(
            resolve_format(Some(OutputFormat::Markdown), None),
            OutputFormat::Markdown
        );
    }

    #[test]
    fn test_resolve_format_unparseable_config_falls_back_to_default() {
        // Pins the safety net; `validate_config_format` makes this unreachable from the
        // normal config path (#1113).
        assert_eq!(
            resolve_format(None, Some("not-a-format")),
            OutputFormat::Json
        );
    }

    // --- resolve_check_cve ---

    #[test]
    fn test_resolve_check_cve_opt_out_wins() {
        assert!(!resolve_check_cve(true, Some(true)));
    }

    #[test]
    fn test_resolve_check_cve_config_false() {
        assert!(!resolve_check_cve(false, Some(false)));
    }

    #[test]
    fn test_resolve_check_cve_default_true() {
        assert!(resolve_check_cve(false, None));
    }

    // --- resolve_severity_threshold ---

    #[test]
    fn test_resolve_severity_threshold_cli_wins() {
        assert_eq!(
            resolve_severity_threshold(Some(Severity::Critical), Some("low")),
            Some(Severity::Critical)
        );
    }

    #[test]
    fn test_resolve_severity_threshold_config_case_insensitive() {
        assert_eq!(
            resolve_severity_threshold(None, Some("HIGH")),
            Some(Severity::High)
        );
    }

    #[test]
    fn test_resolve_severity_threshold_unknown_string_is_none() {
        // Unreachable from the config path after #1113 (validate_config_severity_threshold
        // rejects unknown values). Kept as a safety-net pin for the `_ => None` arm.
        assert_eq!(
            resolve_severity_threshold(None, Some("not-a-severity")),
            None
        );
    }

    #[test]
    fn test_resolve_severity_threshold_none() {
        assert_eq!(resolve_severity_threshold(None, None), None);
    }

    // --- resolve_cvss_threshold ---

    #[test]
    fn test_resolve_cvss_threshold_cli_wins() {
        assert_eq!(resolve_cvss_threshold(Some(8.5), Some(5.0)), Some(8.5));
    }

    #[test]
    fn test_resolve_cvss_threshold_config_cast_to_f32() {
        assert_eq!(resolve_cvss_threshold(None, Some(6.0)), Some(6.0));
    }

    #[test]
    fn test_resolve_cvss_threshold_none() {
        assert_eq!(resolve_cvss_threshold(None, None), None);
    }

    // --- resolve_abandoned_threshold_days ---

    #[test]
    fn test_resolve_fresh_release_days_cli_wins() {
        assert_eq!(resolve_fresh_release_days(Some(3), Some(14)), 3);
    }

    #[test]
    fn test_resolve_fresh_release_days_config_wins_over_default() {
        assert_eq!(resolve_fresh_release_days(None, Some(14)), 14);
    }

    #[test]
    fn test_resolve_fresh_release_days_default() {
        assert_eq!(
            resolve_fresh_release_days(None, None),
            DEFAULT_FRESH_RELEASE_DAYS
        );
        assert_eq!(DEFAULT_FRESH_RELEASE_DAYS, 7);
    }

    #[test]
    fn test_resolve_abandoned_threshold_days_cli_wins() {
        assert_eq!(resolve_abandoned_threshold_days(Some(90), Some(365)), 90);
    }

    #[test]
    fn test_resolve_abandoned_threshold_days_config_wins_over_default() {
        assert_eq!(resolve_abandoned_threshold_days(None, Some(365)), 365);
    }

    #[test]
    fn test_resolve_abandoned_threshold_days_default() {
        assert_eq!(
            resolve_abandoned_threshold_days(None, None),
            DEFAULT_ABANDONED_THRESHOLD_DAYS
        );
        assert_eq!(DEFAULT_ABANDONED_THRESHOLD_DAYS, 730);
    }

    // --- resolve_exclude_groups ---

    #[test]
    fn test_resolve_exclude_groups_cli_overrides_config_entirely() {
        let cli = vec!["dev".to_string()];
        let config = vec!["lint".to_string()];
        let result = resolve_exclude_groups(&cli, Some(&config));
        assert_eq!(result, vec!["dev"]);
    }

    #[test]
    fn test_resolve_exclude_groups_config_only() {
        let config = vec!["dev".to_string(), "lint".to_string()];
        let result = resolve_exclude_groups(&[], Some(&config));
        assert_eq!(result, vec!["dev", "lint"]);
    }

    #[test]
    fn test_resolve_exclude_groups_both_empty() {
        let result = resolve_exclude_groups(&[], None);
        assert!(result.is_empty());
    }

    // --- validate_config_format ---

    #[test]
    fn test_validate_config_format_accepts_valid_values() {
        for value in [
            "json", "JSON", "Json", "markdown", "Markdown", "md", "MD", "sarif", "SARIF", "Sarif",
        ] {
            assert!(
                validate_config_format(Some(value)).is_ok(),
                "rejected valid format: {value}"
            );
        }
    }

    #[test]
    fn test_validate_config_format_rejects_invalid_values() {
        for value in ["xml", "markdwon", "", " json"] {
            assert!(
                matches!(
                    validate_config_format(Some(value)),
                    Err(ConfigError::InvalidFormat { .. })
                ),
                "accepted invalid format: {value}"
            );
        }
    }

    #[test]
    fn test_validate_config_format_accepts_none() {
        assert!(validate_config_format(None).is_ok());
    }

    // --- validate_config_severity_threshold ---

    #[test]
    fn test_validate_config_severity_threshold_accepts_valid_values() {
        for value in [
            "low", "LOW", "Low", "medium", "MEDIUM", "high", "HIGH", "critical", "CRITICAL",
        ] {
            assert!(
                validate_config_severity_threshold(Some(value)).is_ok(),
                "rejected valid severity: {value}"
            );
        }
    }

    #[test]
    fn test_validate_config_severity_threshold_rejects_invalid_values() {
        for value in ["HIHG", "extreme", "none", "", "1"] {
            assert!(
                matches!(
                    validate_config_severity_threshold(Some(value)),
                    Err(ConfigError::InvalidSeverityThreshold { .. })
                ),
                "accepted invalid severity: {value}"
            );
        }
    }

    #[test]
    fn test_validate_config_severity_threshold_accepts_none() {
        assert!(validate_config_severity_threshold(None).is_ok());
    }

    // --- validate_config_lang ---

    #[test]
    fn test_validate_config_lang_accepts_valid_values() {
        for value in ["en", "ja"] {
            assert!(
                validate_config_lang(Some(value)).is_ok(),
                "rejected valid lang: {value}"
            );
        }
    }

    #[test]
    fn test_validate_config_lang_rejects_invalid_values() {
        for value in ["fr", "EN", "JA", "", " en"] {
            assert!(
                matches!(
                    validate_config_lang(Some(value)),
                    Err(ConfigError::InvalidLang { .. })
                ),
                "accepted invalid lang: {value}"
            );
        }
    }

    #[test]
    fn test_validate_config_lang_accepts_none() {
        assert!(validate_config_lang(None).is_ok());
    }

    // --- resolve_lang ---

    #[test]
    fn test_resolve_lang_no_cli_no_config_defaults_to_en() {
        assert_eq!(resolve_lang(None, None), Locale::En);
    }

    #[test]
    fn test_resolve_lang_no_cli_uses_config() {
        assert_eq!(resolve_lang(None, Some("ja")), Locale::Ja);
    }

    #[test]
    fn test_resolve_lang_cli_wins_over_config() {
        assert_eq!(resolve_lang(Some(Locale::En), Some("ja")), Locale::En);
    }

    #[test]
    fn test_resolve_lang_cli_without_config() {
        assert_eq!(resolve_lang(Some(Locale::Ja), None), Locale::Ja);
    }

    #[test]
    fn test_resolve_lang_unparseable_config_falls_back_to_default() {
        assert_eq!(resolve_lang(None, Some("not-a-lang")), Locale::En);
    }

    // --- validate_config_check_minimum_elements ---

    #[test]
    fn test_validate_config_check_minimum_elements_none_ok() {
        assert!(validate_config_check_minimum_elements(None).is_ok());
    }

    #[test]
    fn test_validate_config_check_minimum_elements_valid() {
        for value in ["cisa2026", "bsi", "cra"] {
            assert!(
                validate_config_check_minimum_elements(Some(value)).is_ok(),
                "expected {value} to be valid"
            );
        }
    }

    #[test]
    fn test_validate_config_check_minimum_elements_invalid() {
        let result = validate_config_check_minimum_elements(Some("nist"));
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(err, ConfigError::InvalidCheckMinimumElements { value } if value == "nist")
        );
    }

    // --- resolve_check_minimum_elements ---

    #[test]
    fn test_resolve_check_minimum_elements_none() {
        assert_eq!(resolve_check_minimum_elements(None, None), None);
    }

    #[test]
    fn test_resolve_check_minimum_elements_from_cli() {
        assert_eq!(
            resolve_check_minimum_elements(Some("bsi"), None),
            Some(MinimumElementsProfile::Bsi)
        );
    }

    #[test]
    fn test_resolve_check_minimum_elements_from_config() {
        assert_eq!(
            resolve_check_minimum_elements(None, Some("cra")),
            Some(MinimumElementsProfile::Cra)
        );
    }

    #[test]
    fn test_resolve_check_minimum_elements_cli_wins_over_config() {
        assert_eq!(
            resolve_check_minimum_elements(Some("cisa2026"), Some("bsi")),
            Some(MinimumElementsProfile::Cisa2026)
        );
    }
}
