use owo_colors::OwoColorize;

use std::path::{Path, PathBuf};

use crate::adapters::outbound::factories::PresenterType;
use crate::adapters::outbound::filesystem::BaselineFileRepository;
use crate::i18n::Messages;
use crate::ports::outbound::BaselineRepository;
use crate::sbom_generation::domain::baseline::VulnerabilityBaseline;
use crate::shared::security::sanitize_uv_command_env;
use crate::shared::Result;

pub fn display_banner() {
    let version = env!("CARGO_PKG_VERSION");
    eprintln!(
        "{} {} {}",
        "🚀".bright_yellow(),
        "uv-sbom".bright_cyan().bold(),
        format!("v{}", version).bright_green()
    );
    eprintln!();
}

/// Resolves the effective value of `suggest_fix` after pre-flight validation.
///
/// Returns `false` immediately when `suggest_fix` is `false`.
/// When `suggest_fix` is `true`, verifies that:
/// - the `uv` CLI is available in PATH
/// - `pyproject.toml` exists in the given project directory
///
/// Prints a warning and returns `false` on the first failing condition.
pub fn resolve_suggest_fix(
    suggest_fix: bool,
    project_path: &std::path::Path,
    msgs: &Messages,
) -> bool {
    if !suggest_fix {
        return false;
    }
    let mut cmd = std::process::Command::new("uv");
    cmd.arg("--version");
    sanitize_uv_command_env(&mut cmd);
    let uv_available = cmd.output().map(|o| o.status.success()).unwrap_or(false);
    if !uv_available {
        eprintln!("{}", msgs.warn_suggest_fix_requires_uv);
        return false;
    }
    if !project_path.join("pyproject.toml").exists() {
        eprintln!("{}", msgs.warn_suggest_fix_requires_pyproject);
        return false;
    }
    true
}

/// Validates that the project path is a valid directory.
///
/// This delegates to `validate_directory_path` in `shared::security`,
/// which provides comprehensive security validation including:
/// - Existence check
/// - Symlink rejection
/// - Directory type verification
/// - Path canonicalization for traversal prevention
pub fn validate_project_path(path: &std::path::Path) -> Result<()> {
    crate::shared::security::validate_directory_path(path)
}

/// Loads the vulnerability baseline at `path` (`--baseline` / `baseline_file`),
/// printing a progress line when it is loaded and a warning when the file does
/// not exist (the run then continues without a baseline). Shared by normal mode
/// and `--export-vex` mode (#1412).
///
/// # Errors
///
/// Returns an error when the baseline file exists but cannot be read safely
/// or is not a valid baseline document (see `BaselineFileRepository::load`).
pub fn load_baseline(path: Option<&str>, msgs: &Messages) -> Result<Option<VulnerabilityBaseline>> {
    let Some(baseline_path) = path else {
        return Ok(None);
    };
    match BaselineFileRepository.load(Path::new(baseline_path))? {
        Some(b) => {
            eprintln!(
                "{}",
                Messages::format(msgs.progress_baseline_loaded, &[baseline_path])
            );
            Ok(Some(b))
        }
        None => {
            eprintln!(
                "{}",
                Messages::format(msgs.warn_baseline_not_found, &[baseline_path])
            );
            Ok(None)
        }
    }
}

/// Builds the `PresenterType` for `--output`: a file when given, else stdout.
pub fn presenter_type_for(output: Option<String>) -> PresenterType {
    match output {
        Some(path) => PresenterType::File(PathBuf::from(path)),
        None => PresenterType::Stdout,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::Locale;
    use std::fs;
    use std::path::PathBuf;
    use tempfile::TempDir;

    #[test]
    fn test_validate_project_path_valid_directory() {
        let temp_dir = TempDir::new().unwrap();
        let result = validate_project_path(temp_dir.path());
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_project_path_nonexistent() {
        let nonexistent_path = PathBuf::from("/nonexistent/path/that/does/not/exist");
        let result = validate_project_path(&nonexistent_path);
        assert!(result.is_err());

        let err = result.unwrap_err();
        let err_string = format!("{}", err);
        assert!(err_string.contains("Directory does not exist"));
    }

    #[test]
    fn test_validate_project_path_file_not_directory() {
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("test_file.txt");
        fs::write(&file_path, "test content").unwrap();

        let result = validate_project_path(&file_path);
        assert!(result.is_err());

        let err = result.unwrap_err();
        let err_string = format!("{}", err);
        assert!(err_string.contains("Not a directory"));
    }

    #[test]
    fn test_validate_project_path_current_directory() {
        let current_dir = std::env::current_dir().unwrap();
        let result = validate_project_path(&current_dir);
        assert!(result.is_ok());
    }

    #[test]
    fn test_resolve_suggest_fix_disabled() {
        let temp_dir = TempDir::new().unwrap();
        let msgs = Messages::for_locale(Locale::En);
        // When suggest_fix is false, always returns false without checking anything
        assert!(!resolve_suggest_fix(false, temp_dir.path(), msgs));
    }

    #[test]
    fn test_resolve_suggest_fix_missing_pyproject_toml() {
        let temp_dir = TempDir::new().unwrap();
        let msgs = Messages::for_locale(Locale::En);
        // No pyproject.toml in temp dir; only meaningful when uv is available
        let uv_available = std::process::Command::new("uv")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if uv_available {
            assert!(!resolve_suggest_fix(true, temp_dir.path(), msgs));
        }
    }

    #[test]
    fn test_resolve_suggest_fix_with_pyproject_toml() {
        let temp_dir = TempDir::new().unwrap();
        let msgs = Messages::for_locale(Locale::En);
        fs::write(
            temp_dir.path().join("pyproject.toml"),
            "[project]\nname = \"test\"\n",
        )
        .unwrap();
        let uv_available = std::process::Command::new("uv")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        // Result should match uv availability
        assert_eq!(
            resolve_suggest_fix(true, temp_dir.path(), msgs),
            uv_available
        );
    }
}
