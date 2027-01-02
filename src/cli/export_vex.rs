//! `--export-vex` mode (#1412, parent #1247).
//!
//! Writes a CycloneDX VEX document built from the run's vulnerability
//! suppressions — the config file's `ignore_cves`, `--ignore-cve`, and the
//! `--baseline` file — instead of an SBOM. The mode reads no dependency data
//! beyond the project's own name and version (for `metadata.component`) and
//! makes no network requests.

use std::path::{Path, PathBuf};

use chrono::Utc;

use crate::adapters::outbound::factories::PresenterFactory;
use crate::adapters::outbound::filesystem::FileSystemReader;
use crate::adapters::outbound::formatters::VexFormatter;
use crate::application::read_models::component_bom_ref;
use crate::application::use_cases::{GenerateVexUseCase, VexInput};
use crate::cli::config_resolver::{load_config, merge_config, resolve_lang};
use crate::cli::runner::{
    display_banner, load_baseline, presenter_type_for, validate_project_path,
};
use crate::cli::Args;
use crate::i18n::{Locale, Messages};
use crate::ports::outbound::{LockfileReader, ProjectConfigReader};
use crate::sbom_generation::domain::CveIgnoreRule;
use crate::shared::error::ExitCode;
use crate::shared::Result;

/// Runs `--export-vex` mode: resolves the suppressions, builds the VEX
/// document, and writes it to stdout or `--output`.
///
/// A missing baseline file is a warning, not an error (as in normal mode), so
/// the result is then a valid VEX document with only the `ignore_cves`
/// statements, or none. Always exits 0 on success: a VEX export reports
/// assessments, not findings.
///
/// # Errors
///
/// Returns an error when the project path is invalid, the config file cannot
/// be loaded or merged, the baseline file exists but cannot be read or parsed,
/// or the VEX document cannot be serialized or written to `--output`.
pub(crate) fn run_export_vex(args: Args) -> Result<ExitCode> {
    display_banner();

    let early_locale = args.lang.unwrap_or(Locale::En);

    let project_path = PathBuf::from(args.path.as_deref().unwrap_or("."));
    validate_project_path(&project_path)?;

    let config = load_config(&args, &project_path, early_locale)?;
    let locale = resolve_lang(args.lang, config.as_ref().and_then(|c| c.lang.as_deref()));
    let msgs = Messages::for_locale(locale);
    let merged = merge_config(&args, &config)?;

    let baseline = load_baseline(merged.baseline_file.as_deref(), msgs)?;

    eprintln!("{}", msgs.progress_generating_vex);

    let reader = FileSystemReader::new();
    let project_name = reader.read_project_name(&project_path).ok();
    let bom_ref = project_name
        .as_deref()
        .and_then(|name| resolve_vex_bom_ref(&reader, &project_path, name));

    let document = GenerateVexUseCase::new().execute(VexInput {
        ignore_cves: merged.ignore_cves.iter().map(CveIgnoreRule::from).collect(),
        baseline,
        project_name,
        bom_ref,
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        timestamp: Utc::now().to_rfc3339(),
    });

    eprintln!(
        "{}",
        Messages::format(
            msgs.progress_vex_statements,
            &[&document.statement_count().to_string()],
        )
    );

    let output = VexFormatter::new().format(&document)?;
    PresenterFactory::create(presenter_type_for(args.output), locale).present(&output)?;

    Ok(ExitCode::Success)
}

/// Returns the bom-ref the CycloneDX SBOM gives the project's own component
/// (`{name}-{version}`, see the CycloneDX metadata builder), so the VEX
/// document's `metadata.component` matches the SBOM generated for the same
/// project. `None` when `uv.lock` cannot be read or does not list the project.
fn resolve_vex_bom_ref(
    reader: &FileSystemReader,
    project_path: &Path,
    name: &str,
) -> Option<String> {
    let (packages, _) = reader.read_and_parse_lockfile(project_path).ok()?;
    packages
        .iter()
        .find(|p| p.name() == name)
        .map(|p| component_bom_ref(name, p.version()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    const LOCKFILE: &str = r#"version = 1
requires-python = ">=3.12"

[[package]]
name = "my-app"
version = "1.2.0"
source = { virtual = "." }
dependencies = [{ name = "requests" }]

[[package]]
name = "requests"
version = "2.31.0"
source = { registry = "https://pypi.org/simple" }
"#;

    #[test]
    fn test_resolve_vex_bom_ref_matches_sbom_component_ref() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("uv.lock"), LOCKFILE).unwrap();
        let reader = FileSystemReader::new();
        assert_eq!(
            resolve_vex_bom_ref(&reader, dir.path(), "my-app").as_deref(),
            Some("my-app-1.2.0")
        );
    }

    #[test]
    fn test_resolve_vex_bom_ref_none_when_project_not_in_lockfile() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("uv.lock"), LOCKFILE).unwrap();
        let reader = FileSystemReader::new();
        assert_eq!(resolve_vex_bom_ref(&reader, dir.path(), "other"), None);
    }

    #[test]
    fn test_resolve_vex_bom_ref_none_without_lockfile() {
        let dir = TempDir::new().unwrap();
        let reader = FileSystemReader::new();
        assert_eq!(resolve_vex_bom_ref(&reader, dir.path(), "my-app"), None);
    }
}
