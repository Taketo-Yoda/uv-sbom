//! Configuration file support for uv-sbom.
//!
//! Provides YAML-based configuration through `uv-sbom.config.yml` files,
//! including data structures, file loading, and validation.

use crate::shared::error::SbomError;
use crate::shared::security::read_file_with_security;
use serde::Deserialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const CONFIG_FILENAME: &str = "uv-sbom.config.yml";

/// Errors produced while generating, loading, or validating a config file.
///
/// Variants carry structured data only; the `#[error(...)]` templates below are
/// the untranslated English fallback text, matched byte-for-byte by existing
/// tests. The locale-aware rendering used by the CLI
/// lives in `src/cli/error_display.rs`, not here — this module must stay free
/// of any `i18n` dependency (see `.claude/CLAUDE.md` → "Error Message
/// Localization Policy", decided in #832).
///
/// Kept separate from `SbomError` in `src/shared/error.rs` so the CLI can
/// localize every config failure with one exhaustive match in
/// `render_config_error`. Failures from the shared file reader are mapped onto
/// these variants in `map_read_error`.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// `generate_config_template` was asked to write `filename` into `dir`, but
    /// a file with that name already exists there.
    #[error("{filename} already exists in {dir}. Use a different directory or remove the existing file.")]
    TemplateAlreadyExists {
        filename: &'static str,
        dir: PathBuf,
    },

    /// `generate_config_template` failed to write the template file to `path`.
    #[error("Failed to write config template to: {path}")]
    TemplateWriteFailed {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// `load_config_from_path` failed to read the config file at `path`.
    #[error("Failed to read config file: {path}\n\n💡 Hint: Check that the file exists and is readable.")]
    ReadFailed {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// `load_config_from_path` read `path` successfully but its contents are
    /// not valid YAML matching [`ConfigFile`]'s schema.
    #[error("Failed to parse config file: {path}\n\n💡 Hint: Ensure the file contains valid YAML syntax.")]
    ParseFailed {
        path: PathBuf,
        #[source]
        source: serde_yaml_ng::Error,
    },

    /// `validate_config` found an `ignore_cves` entry at `index` whose `id`
    /// field is empty or whitespace-only.
    #[error(
        "Invalid config: ignore_cves[{index}].id must not be empty.\n\n\
         💡 Hint: Each ignore_cves entry must have a non-empty 'id' field (e.g., \"CVE-2024-1234\")."
    )]
    EmptyIgnoreCveId { index: usize },

    /// `validate_config` found a `license_policy.unknown` value that is not
    /// one of `warn`, `deny`, or `allow`.
    #[error(
        "Invalid config: license_policy.unknown must be one of: warn, deny, allow. Got: \"{value}\""
    )]
    InvalidUnknownLicenseHandling { value: String },

    /// `validate_config` or config resolution found an empty or wildcard-only
    /// entry in a license allow/deny list.
    #[error("Invalid license pattern in {location}: must not be empty or '*'. Got: \"{pattern}\"")]
    InvalidLicensePattern { location: String, pattern: String },

    /// `validate_config` found a top-level `format` value that `OutputFormat`'s
    /// `FromStr` would reject (accepted: `json`, `markdown`, `md`, case-insensitive).
    #[error("Invalid config: format must be one of: json, markdown, sarif. Got: \"{value}\"")]
    InvalidFormat { value: String },

    /// `validate_config` found a `severity_threshold` value that does not match
    /// any `Severity` variant used for threshold filtering.
    #[error("Invalid config: severity_threshold must be one of: low, medium, high, critical. Got: \"{value}\"")]
    InvalidSeverityThreshold { value: String },

    /// `validate_config` found a top-level `lang` value that `Locale`'s `FromStr` impl
    /// would reject (accepted: `en`, `ja`).
    #[error("Invalid config: lang must be one of: en, ja. Got: \"{value}\"")]
    InvalidLang { value: String },

    /// `validate_config` found a `cvss_threshold` value outside the valid
    /// CVSS range (0.0–10.0).
    #[error("Invalid config: cvss_threshold must be between 0.0 and 10.0. Got: {value}")]
    InvalidCvssThreshold { value: f64 },

    /// `load_config_from_path` found a config file larger than the allowed
    /// maximum size.
    #[error("Config file too large: {path} ({size} bytes exceeds {max} byte limit)")]
    FileTooLarge { path: PathBuf, size: u64, max: u64 },

    /// `resolve_check_minimum_elements` found a value that does not match any
    /// `MinimumElementsProfile` variant (accepted: `cisa2026`, `bsi`, `cra`).
    #[error("Invalid config: check_minimum_elements must be one of: cisa2026, bsi, cra. Got: \"{value}\"")]
    InvalidCheckMinimumElements { value: String },
}

/// Template content for `uv-sbom.config.yml`.
const CONFIG_TEMPLATE: &str = r#"# uv-sbom configuration file
# Documentation: https://github.com/Taketo-Yoda/uv-sbom#configuration

# Output format: json | markdown | sarif
# format: json

# Output language: en | ja
# lang: en

# Package exclusion patterns (supports wildcards)
# exclude_packages:
#   - "debug-*"
#   - "test-*"

# Disable CVE vulnerability checking (enabled by default; set to false to opt out)
# check_cve: true

# Severity threshold: low | medium | high | critical
# severity_threshold: high

# CVSS score threshold (0.0 - 10.0)
# cvss_threshold: 7.0

# CVEs to ignore during vulnerability checks
# ignore_cves:
#   - id: CVE-2024-1234
#     reason: "False positive: code path not reachable"
#   - id: CVE-2024-5678

# Enable license compliance checking
# check_license: false

# License compliance policy
# license_policy:
#   allow:
#     - "MIT"
#     - "Apache-2.0"
#     - "BSD-*"
#   deny:
#     - "AGPL-*"
#     - "GPL-*"
#   unknown: warn

# Suggest upgrade paths to fix vulnerable transitive dependencies (requires check_cve: true)
# NOTE: This option is ignored when set via config file; use the --suggest-fix CLI flag instead.
# suggest_fix: false

# Enable workspace mode: generate per-member SBOMs for uv workspaces (equivalent to --workspace flag)
# workspace: false

# Enable abandoned/unmaintained package detection
# check_abandoned: false

# Inactivity threshold in days for abandoned-package detection (default: 730)
# abandoned_threshold_days: 730

# Check for locked package versions yanked on PyPI
# check_yanked: false

# Warn about locked package versions published to PyPI within fresh_release_days
# check_fresh_releases: false

# Age threshold in days for fresh-release detection (default: 7)
# fresh_release_days: 7

# Detect packages sourced from non-PyPI origins (git, path, url, private registries)
# check_non_pypi: false

# Enrich CVE results with EPSS scores and CISA KEV status (requires check_cve: true)
# check_exploitability: false

# Dependency groups to exclude from the SBOM (e.g. dev, test, lint)
# exclude_groups:
#   - "dev"
#   - "test"

# Target Python version for compatibility checking (PEP 440 format, e.g. 3.13)
# target_python: "3.13"

# Path to vulnerability baseline file for suppressing previously-accepted CVE findings
# baseline_file: .uv-sbom-baseline.json

# Validate SBOM against a minimum-elements profile: cisa2026 | bsi | cra
# check_minimum_elements: cisa2026
"#;

/// Generate a config template file in the specified directory.
///
/// Returns the absolute path of the created file on success.
/// Returns an error if the file already exists.
pub fn generate_config_template(dir: &Path) -> Result<PathBuf, ConfigError> {
    let file_path = dir.join(CONFIG_FILENAME);

    if file_path.exists() {
        let abs_path = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
        return Err(ConfigError::TemplateAlreadyExists {
            filename: CONFIG_FILENAME,
            dir: abs_path,
        });
    }

    std::fs::write(&file_path, CONFIG_TEMPLATE).map_err(|source| {
        ConfigError::TemplateWriteFailed {
            path: file_path.clone(),
            source,
        }
    })?;

    let abs_path = file_path
        .canonicalize()
        .unwrap_or_else(|_| file_path.clone());
    Ok(abs_path)
}

/// Top-level configuration file schema.
#[derive(Debug, Deserialize, Default)]
pub struct ConfigFile {
    pub format: Option<String>,
    pub lang: Option<String>,
    pub exclude_packages: Option<Vec<String>>,
    pub check_cve: Option<bool>,
    pub severity_threshold: Option<String>,
    pub cvss_threshold: Option<f64>,
    pub ignore_cves: Option<Vec<IgnoreCve>>,
    pub check_license: Option<bool>,
    pub license_policy: Option<LicensePolicyConfig>,
    pub suggest_fix: Option<bool>,
    pub check_abandoned: Option<bool>,
    pub abandoned_threshold_days: Option<u64>,
    pub check_yanked: Option<bool>,
    pub check_fresh_releases: Option<bool>,
    pub fresh_release_days: Option<u64>,
    pub check_non_pypi: Option<bool>,
    pub check_exploitability: Option<bool>,
    pub exclude_groups: Option<Vec<String>>,
    pub target_python: Option<String>,
    pub baseline_file: Option<String>,
    pub check_minimum_elements: Option<String>,
    /// Captures unknown fields for warnings.
    #[serde(flatten)]
    pub unknown_fields: HashMap<String, serde_yaml_ng::Value>,
}

/// License policy configuration from config file.
#[derive(Debug, Clone, PartialEq, Deserialize, Default)]
pub struct LicensePolicyConfig {
    pub allow: Option<Vec<String>>,
    pub deny: Option<Vec<String>>,
    pub unknown: Option<String>,
}

/// A CVE entry to ignore during vulnerability checks.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct IgnoreCve {
    pub id: String,
    pub reason: Option<String>,
}

impl IgnoreCve {
    /// Returns the reason for ignoring this CVE, if provided
    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }
}

/// Maximum config file size (1 MiB). Config files should be small; this limit
/// defends against resource exhaustion from accidentally or maliciously large
/// files (e.g., YAML billion-laughs anchors).
const MAX_CONFIG_SIZE: u64 = 1024 * 1024;

/// Load config from an explicit path. Returns an error if the file is not found.
///
/// The file is read with [`read_file_with_security`], so symbolic links,
/// non-regular files (FIFOs, devices), and files over [`MAX_CONFIG_SIZE`] are
/// rejected, and the read itself is bounded to that size (#1301).
///
/// Unknown fields are captured in [`ConfigFile::unknown_fields`] but are *not*
/// warned about here: this function has no `Locale`, so emitting a localized,
/// user-facing warning is the caller's responsibility (see
/// `cli::config_resolver::loader::load_config`).
///
/// # Errors
/// - [`ConfigError::ReadFailed`] for a missing file, a symbolic link, a
///   non-regular file, or an I/O or UTF-8 failure
/// - [`ConfigError::FileTooLarge`] for a file over [`MAX_CONFIG_SIZE`], found
///   from its metadata or during the bounded read
/// - [`ConfigError::ParseFailed`] for invalid YAML
/// - any variant returned by `validate_config` for invalid values
pub fn load_config_from_path(path: &Path) -> Result<ConfigFile, ConfigError> {
    let content = read_file_with_security(path, "config file", MAX_CONFIG_SIZE)
        .map_err(|err| map_read_error(path, err))?;

    let config: ConfigFile =
        serde_yaml_ng::from_str(&content).map_err(|source| ConfigError::ParseFailed {
            path: path.to_path_buf(),
            source,
        })?;

    validate_config(&config)?;

    Ok(config)
}

/// Maps a [`read_file_with_security`] error onto the matching [`ConfigError`].
fn map_read_error(path: &Path, err: anyhow::Error) -> ConfigError {
    let source = match err.downcast::<SbomError>() {
        Ok(SbomError::FileTooLarge { size, max, .. }) => {
            return ConfigError::FileTooLarge {
                path: path.to_path_buf(),
                size,
                max,
            };
        }
        Ok(SbomError::SecurityError { reason, hint, .. }) => std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{reason}; {hint}"),
        ),
        Ok(SbomError::FileReadError { details, .. }) => std::io::Error::other(details),
        Ok(other) => std::io::Error::other(other.to_string()),
        Err(other) => std::io::Error::other(other.to_string()),
    };
    ConfigError::ReadFailed {
        path: path.to_path_buf(),
        source,
    }
}

/// Auto-discover config in a directory. Returns `None` silently if not found.
pub fn discover_config(dir: &Path) -> Result<Option<ConfigFile>, ConfigError> {
    let config_path = dir.join(CONFIG_FILENAME);

    if !config_path.exists() {
        return Ok(None);
    }

    let config = load_config_from_path(&config_path)?;
    Ok(Some(config))
}

/// Validate the loaded configuration.
///
/// Checks `ignore_cves`, license allow/deny patterns, and
/// `license_policy.unknown` only. Format and severity_threshold validation has
/// been moved to `config_resolver`'s `merge_config` (#1113), where the domain
/// value objects (`OutputFormat`, `Severity`) are in scope.
fn validate_config(config: &ConfigFile) -> Result<(), ConfigError> {
    if let Some(ref ignore_cves) = config.ignore_cves {
        for (i, entry) in ignore_cves.iter().enumerate() {
            if entry.id.trim().is_empty() {
                return Err(ConfigError::EmptyIgnoreCveId { index: i });
            }
        }
    }

    if let Some(ref lp) = config.license_policy {
        for (field, patterns) in [("allow", lp.allow.as_deref()), ("deny", lp.deny.as_deref())] {
            if let Some(patterns) = patterns {
                for (index, pattern) in patterns.iter().enumerate() {
                    let trimmed = pattern.trim();
                    if trimmed.is_empty() || trimmed == "*" {
                        return Err(ConfigError::InvalidLicensePattern {
                            location: format!("license_policy.{field}[{index}]"),
                            pattern: pattern.clone(),
                        });
                    }
                }
            }
        }
        if let Some(ref unknown) = lp.unknown {
            let valid = ["warn", "deny", "allow"];
            if !valid.contains(&unknown.to_lowercase().as_str()) {
                return Err(ConfigError::InvalidUnknownLicenseHandling {
                    value: unknown.clone(),
                });
            }
        }
    }

    if let Some(threshold) = config.cvss_threshold {
        if !(0.0..=10.0).contains(&threshold) {
            return Err(ConfigError::InvalidCvssThreshold { value: threshold });
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn test_load_valid_config() {
        let dir = TempDir::new().unwrap();
        let config_path = dir.path().join("config.yml");
        fs::write(
            &config_path,
            r#"
format: markdown
exclude_packages:
  - setuptools
  - pip
check_cve: true
severity_threshold: HIGH
cvss_threshold: 7.0
ignore_cves:
  - id: CVE-2024-1234
    reason: "Not applicable to our usage"
  - id: CVE-2024-5678
"#,
        )
        .unwrap();

        let config = load_config_from_path(&config_path).unwrap();
        assert_eq!(config.format.as_deref(), Some("markdown"));
        assert_eq!(
            config.exclude_packages.as_deref(),
            Some(&["setuptools".to_string(), "pip".to_string()][..])
        );
        assert_eq!(config.check_cve, Some(true));
        assert_eq!(config.severity_threshold.as_deref(), Some("HIGH"));
        assert_eq!(config.cvss_threshold, Some(7.0));
        let cves = config.ignore_cves.unwrap();
        assert_eq!(cves.len(), 2);
        assert_eq!(cves[0].id, "CVE-2024-1234");
        assert_eq!(
            cves[0].reason.as_deref(),
            Some("Not applicable to our usage")
        );
        assert_eq!(cves[1].id, "CVE-2024-5678");
        assert!(cves[1].reason.is_none());
    }

    #[test]
    fn test_discover_config_found() {
        let dir = TempDir::new().unwrap();
        let config_path = dir.path().join(CONFIG_FILENAME);
        fs::write(
            &config_path,
            r#"
format: json
check_cve: false
"#,
        )
        .unwrap();

        let config = discover_config(dir.path()).unwrap();
        assert!(config.is_some());
        let config = config.unwrap();
        assert_eq!(config.format.as_deref(), Some("json"));
        assert_eq!(config.check_cve, Some(false));
    }

    #[test]
    fn test_discover_config_not_found() {
        let dir = TempDir::new().unwrap();
        let config = discover_config(dir.path()).unwrap();
        assert!(config.is_none());
    }

    #[test]
    fn test_load_config_missing_file() {
        let err = load_config_from_path(Path::new("/nonexistent/config.yml")).unwrap_err();
        assert!(matches!(err, ConfigError::ReadFailed { .. }));
        let err = format!("{}", err);
        assert!(err.contains("Failed to read config file"));
    }

    #[test]
    fn test_load_config_parse_error() {
        let dir = TempDir::new().unwrap();
        let config_path = dir.path().join("bad.yml");
        fs::write(&config_path, "invalid: yaml: [[[broken").unwrap();

        let result = load_config_from_path(&config_path);
        assert!(result.is_err());
        let err = format!("{}", result.unwrap_err());
        assert!(err.contains("Failed to parse config file"));
    }

    #[test]
    fn test_empty_cve_id_validation_error() {
        let dir = TempDir::new().unwrap();
        let config_path = dir.path().join("config.yml");
        fs::write(
            &config_path,
            r#"
ignore_cves:
  - id: ""
    reason: "empty id"
"#,
        )
        .unwrap();

        let result = load_config_from_path(&config_path);
        assert!(result.is_err());
        let err = format!("{}", result.unwrap_err());
        assert!(err.contains("must not be empty"));
    }

    #[test]
    fn test_whitespace_only_cve_id_validation_error() {
        let dir = TempDir::new().unwrap();
        let config_path = dir.path().join("config.yml");
        fs::write(
            &config_path,
            r#"
ignore_cves:
  - id: "   "
    reason: "whitespace only"
"#,
        )
        .unwrap();

        let result = load_config_from_path(&config_path);
        assert!(result.is_err());
        let err = format!("{}", result.unwrap_err());
        assert!(err.contains("must not be empty"));
    }

    #[test]
    fn test_unknown_fields_captured() {
        let dir = TempDir::new().unwrap();
        let config_path = dir.path().join("config.yml");
        fs::write(
            &config_path,
            r#"
format: json
unknown_field: true
another_unknown: value
"#,
        )
        .unwrap();

        let config = load_config_from_path(&config_path).unwrap();
        assert_eq!(config.unknown_fields.len(), 2);
        assert!(config.unknown_fields.contains_key("unknown_field"));
        assert!(config.unknown_fields.contains_key("another_unknown"));
    }

    #[test]
    fn test_default_config() {
        let config = ConfigFile::default();
        assert!(config.format.is_none());
        assert!(config.exclude_packages.is_none());
        assert!(config.check_cve.is_none());
        assert!(config.severity_threshold.is_none());
        assert!(config.cvss_threshold.is_none());
        assert!(config.ignore_cves.is_none());
        assert!(config.check_abandoned.is_none());
        assert!(config.abandoned_threshold_days.is_none());
        assert!(config.check_fresh_releases.is_none());
        assert!(config.fresh_release_days.is_none());
        assert!(config.check_non_pypi.is_none());
        assert!(config.exclude_groups.is_none());
        assert!(config.target_python.is_none());
        assert!(config.unknown_fields.is_empty());
    }

    #[test]
    fn test_load_config_with_exclude_groups() {
        let dir = TempDir::new().unwrap();
        let config_path = dir.path().join("config.yml");
        fs::write(
            &config_path,
            r#"
exclude_groups:
  - dev
  - test
  - lint
"#,
        )
        .unwrap();

        let config = load_config_from_path(&config_path).unwrap();
        let groups = config.exclude_groups.unwrap();
        assert_eq!(groups, vec!["dev", "test", "lint"]);
    }

    #[test]
    fn test_template_is_valid_yaml_when_uncommented() {
        // Remove comment markers from YAML config lines (skip header comments)
        let uncommented: String = CONFIG_TEMPLATE
            .lines()
            .filter_map(|line| {
                let trimmed = line.trim_start();
                if let Some(content) = trimmed.strip_prefix("# ") {
                    // Skip non-YAML header lines (no colon = not a key-value pair or list item)
                    if content.contains(':')
                        || content.starts_with("  - ")
                        || content.starts_with("- ")
                    {
                        Some(content.to_string())
                    } else {
                        None
                    }
                } else if trimmed == "#" {
                    None
                } else {
                    Some(line.to_string())
                }
            })
            .collect::<Vec<_>>()
            .join("\n");

        let result: std::result::Result<ConfigFile, _> = serde_yaml_ng::from_str(&uncommented);
        assert!(
            result.is_ok(),
            "Template should be valid YAML when uncommented: {:?}\nContent:\n{}",
            result.err(),
            uncommented
        );
        let config = result.unwrap();
        assert_eq!(config.check_fresh_releases, Some(false));
        assert_eq!(config.fresh_release_days, Some(7));
    }

    #[test]
    fn test_load_config_with_fresh_release_keys() {
        let dir = TempDir::new().unwrap();
        let config_path = dir.path().join("config.yml");
        fs::write(
            &config_path,
            "check_fresh_releases: true\nfresh_release_days: 3\n",
        )
        .unwrap();

        let config = load_config_from_path(&config_path).unwrap();
        assert_eq!(config.check_fresh_releases, Some(true));
        assert_eq!(config.fresh_release_days, Some(3));
        assert!(config.unknown_fields.is_empty());
    }

    #[test]
    fn test_generate_config_template_creates_file() {
        let dir = TempDir::new().unwrap();
        let result = generate_config_template(dir.path());
        assert!(result.is_ok());

        let created_path = result.unwrap();
        assert!(created_path.exists());

        let content = fs::read_to_string(&created_path).unwrap();
        assert!(content.contains("uv-sbom configuration file"));
        assert!(content.contains("format: json"));
        assert!(content.contains("exclude_packages:"));
        assert!(content.contains("check_cve:"));
        assert!(content.contains("ignore_cves:"));
    }

    #[test]
    fn test_generate_config_template_fails_if_exists() {
        let dir = TempDir::new().unwrap();
        let config_path = dir.path().join(CONFIG_FILENAME);
        fs::write(&config_path, "existing content").unwrap();

        let result = generate_config_template(dir.path());
        assert!(result.is_err());
        let err = format!("{}", result.unwrap_err());
        assert!(err.contains("already exists"));
    }

    #[test]
    fn test_invalid_format_display_matches_en_template() {
        let err = ConfigError::InvalidFormat {
            value: "xml".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "Invalid config: format must be one of: json, markdown, sarif. Got: \"xml\""
        );
    }

    #[test]
    fn test_invalid_severity_threshold_display_matches_en_template() {
        let err = ConfigError::InvalidSeverityThreshold {
            value: "HIHG".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "Invalid config: severity_threshold must be one of: low, medium, high, critical. Got: \"HIHG\""
        );
    }

    #[test]
    fn test_cvss_threshold_validation_rejects_out_of_range() {
        let dir = TempDir::new().unwrap();
        let config_path = dir.path().join("config.yml");
        fs::write(&config_path, "cvss_threshold: 999.0\n").unwrap();
        let err = load_config_from_path(&config_path).unwrap_err();
        assert!(matches!(err, ConfigError::InvalidCvssThreshold { value } if value == 999.0));
    }

    #[test]
    fn test_cvss_threshold_validation_accepts_valid_range() {
        let dir = TempDir::new().unwrap();
        let config_path = dir.path().join("config.yml");
        fs::write(&config_path, "cvss_threshold: 7.5\n").unwrap();
        let config = load_config_from_path(&config_path).unwrap();
        assert_eq!(config.cvss_threshold, Some(7.5));
    }

    #[test]
    fn test_config_file_size_limit() {
        let dir = TempDir::new().unwrap();
        let config_path = dir.path().join("config.yml");
        let big_content = "a: ".to_string() + &"x".repeat(2 * 1024 * 1024);
        fs::write(&config_path, big_content).unwrap();
        let err = load_config_from_path(&config_path).unwrap_err();
        assert!(matches!(err, ConfigError::FileTooLarge { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn test_config_symlink_rejected() {
        let dir = TempDir::new().unwrap();
        let real_path = dir.path().join("real_config.yml");
        let link_path = dir.path().join("link_config.yml");

        fs::write(&real_path, "format: markdown\n").unwrap();
        std::os::unix::fs::symlink(&real_path, &link_path).unwrap();

        let err = load_config_from_path(&link_path).unwrap_err();
        assert!(matches!(err, ConfigError::ReadFailed { .. }));
        if let ConfigError::ReadFailed { source, .. } = &err {
            assert!(
                source.to_string().contains("symbolic link"),
                "expected 'symbolic link' in source, got: {}",
                source
            );
        }
    }

    fn assert_read_failed_with(err: &ConfigError, needle: &str) {
        match err {
            ConfigError::ReadFailed { source, .. } => assert!(
                source.to_string().contains(needle),
                "expected '{needle}' in source, got: {source}"
            ),
            other => panic!("expected ReadFailed, got: {other:?}"),
        }
    }

    #[test]
    fn test_license_policy_rejects_wildcard_deny_pattern() {
        let dir = TempDir::new().unwrap();
        let config_path = dir.path().join("config.yml");
        fs::write(&config_path, "license_policy:\n  deny:\n    - \"*\"\n").unwrap();

        let err = load_config_from_path(&config_path).unwrap_err();
        assert!(
            err.to_string().contains("license_policy.deny"),
            "unexpected config error: {err}"
        );
    }

    #[test]
    fn test_license_policy_rejects_empty_allow_pattern() {
        let dir = TempDir::new().unwrap();
        let config_path = dir.path().join("config.yml");
        fs::write(
            &config_path,
            "license_policy:\n  allow:\n    - \"MIT\"\n    - \"  \"\n",
        )
        .unwrap();

        let err = load_config_from_path(&config_path).unwrap_err();
        assert!(
            err.to_string().contains("license_policy.allow[1]"),
            "unexpected config error: {err}"
        );
    }

    #[test]
    fn test_config_file_at_size_limit_accepted() {
        let dir = TempDir::new().unwrap();
        let config_path = dir.path().join("config.yml");
        let mut content = "format: json\n".to_string();
        content.push_str(&"#".repeat(MAX_CONFIG_SIZE as usize - content.len()));
        fs::write(&config_path, content).unwrap();
        let config = load_config_from_path(&config_path).unwrap();
        assert_eq!(config.format.as_deref(), Some("json"));
    }

    #[cfg(unix)]
    #[test]
    fn test_config_device_file_rejected() {
        let err = load_config_from_path(Path::new("/dev/null")).unwrap_err();
        assert_read_failed_with(&err, "not a regular file");
    }

    #[cfg(unix)]
    #[test]
    fn test_config_fifo_rejected() {
        let dir = TempDir::new().unwrap();
        let fifo_path = dir.path().join("fifo_config.yml");
        let created = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        if !created {
            return;
        }

        let err = load_config_from_path(&fifo_path).unwrap_err();
        assert_read_failed_with(&err, "not a regular file");
    }

    #[cfg(unix)]
    #[test]
    fn test_config_dangling_symlink_rejected() {
        let dir = TempDir::new().unwrap();
        let link_path = dir.path().join("dangling_config.yml");

        std::os::unix::fs::symlink("/nonexistent/target", &link_path).unwrap();

        let err = load_config_from_path(&link_path).unwrap_err();
        assert!(matches!(err, ConfigError::ReadFailed { .. }));
        if let ConfigError::ReadFailed { source, .. } = &err {
            assert!(
                source.to_string().contains("symbolic link"),
                "expected 'symbolic link' in source, got: {}",
                source
            );
        }
    }
}
