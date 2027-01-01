use anyhow::{anyhow, Result};
use pep440_rs::Version;
use std::ffi::OsStr;
use std::path::Path;
use std::process::ExitStatus;
use std::str::FromStr;

use crate::sbom_generation::domain::package::normalize_name;
use crate::sbom_generation::domain::TargetedSimulationOutcome;
use crate::shared::security::redact_url_credentials_in_text;

use super::UvLockAdapter;

impl UvLockAdapter {
    /// Implementation of [`UvLockSimulator::simulate_upgrade_to`] with the
    /// `uv` program injectable, so tests can point it at a stub or a missing
    /// binary without mutating the process-global PATH.
    pub(crate) async fn simulate_upgrade_to_with(
        program: &OsStr,
        package_name: &str,
        target_version: &str,
        project_path: &Path,
    ) -> Result<TargetedSimulationOutcome> {
        // 1. Validate untrusted input before anything is executed
        let target = Self::validate_upgrade_target(package_name, target_version)?;

        // 2. Report a missing uv as a distinguishable outcome, not an error
        if !Self::uv_available(program).await {
            return Ok(TargetedSimulationOutcome::SimulatorUnavailable);
        }

        // 3. Copy the project into a sandbox and run the targeted upgrade
        let temp_dir = Self::prepare_sandbox(project_path)?;
        let upgrade_arg = format!("{}=={}", package_name, target_version);
        let run_output = Self::run_uv_lock_upgrade(program, temp_dir.path(), &upgrade_arg).await?;

        if !run_output.status.success() {
            return Ok(TargetedSimulationOutcome::ResolutionFailed {
                reason: Self::summarize_stderr(&run_output.stderr, run_output.status),
            });
        }

        // 4. Parse the resulting uv.lock and compare against the target
        let new_content = std::fs::read_to_string(temp_dir.path().join("uv.lock"))
            .map_err(|e| anyhow!("Failed to read resulting uv.lock: {}", e))?;
        let new_versions = Self::parse_versions(&new_content)?;

        let normalized_name = normalize_name(package_name);
        let Some(resolved_version) = new_versions
            .iter()
            .find(|(k, _)| normalize_name(k) == normalized_name)
            .map(|(_, v)| v.clone())
        else {
            return Ok(TargetedSimulationOutcome::ResolutionFailed {
                reason: format!("'{}' not present in resolved uv.lock", package_name),
            });
        };

        let Ok(resolved) = Version::from_str(&resolved_version) else {
            return Ok(TargetedSimulationOutcome::ResolutionFailed {
                reason: format!(
                    "unparseable resolved version '{}' for '{}'",
                    resolved_version, package_name
                ),
            });
        };

        if resolved >= target {
            Ok(TargetedSimulationOutcome::Resolved { resolved_version })
        } else {
            Ok(TargetedSimulationOutcome::ResolutionFailed {
                reason: format!(
                    "'{}' resolved to {}, older than target {}",
                    package_name, resolved_version, target_version
                ),
            })
        }
    }

    /// Summarizes a failed `uv lock` run as its trimmed stderr, falling back to
    /// the exit status when stderr is empty.
    fn summarize_stderr(stderr: &[u8], status: ExitStatus) -> String {
        let text = redact_url_credentials_in_text(
            &crate::shared::security::sanitize_control_chars(&String::from_utf8_lossy(stderr)),
        );
        let trimmed = text.trim();
        if trimmed.is_empty() {
            format!("uv lock exited with {}", status)
        } else {
            trimmed.to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{make_project, real_uv_available, repo_path};
    use super::super::UvLockAdapter;
    use crate::sbom_generation::domain::uv_lock_simulator::UvLockSimulator;
    use crate::sbom_generation::domain::TargetedSimulationOutcome;
    use pep440_rs::Version;
    use std::str::FromStr;

    #[tokio::test]
    async fn test_simulate_upgrade_to_missing_uv_is_simulator_unavailable() {
        let project = make_project();
        let program = repo_path("tests/fixtures/uv_stub/nonexistent/uv");
        let outcome = UvLockAdapter::simulate_upgrade_to_with(
            program.as_os_str(),
            "requests",
            "2.32.0",
            project.path(),
        )
        .await
        .unwrap();
        assert_eq!(outcome, TargetedSimulationOutcome::SimulatorUnavailable);
    }

    #[tokio::test]
    async fn test_simulate_upgrade_to_rejects_invalid_input_before_running_uv() {
        let project = make_project();
        // A missing program would yield SimulatorUnavailable if validation were
        // skipped, so an Err here proves validation runs first.
        let program = repo_path("tests/fixtures/uv_stub/nonexistent/uv");
        let result = UvLockAdapter::simulate_upgrade_to_with(
            program.as_os_str(),
            "requests; rm -rf /",
            "2.32.0",
            project.path(),
        )
        .await;
        assert!(result.unwrap_err().to_string().contains("Security"));
    }

    #[cfg(unix)]
    #[test]
    fn test_summarize_stderr_trims_and_falls_back_to_exit_status() {
        use std::os::unix::process::ExitStatusExt;
        use std::process::ExitStatus;
        let status = ExitStatus::from_raw(1 << 8);
        assert_eq!(
            UvLockAdapter::summarize_stderr(b"  conflict detail\n", status),
            "conflict detail"
        );
        assert!(UvLockAdapter::summarize_stderr(b" \n", status).starts_with("uv lock exited with"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_simulate_upgrade_to_resolved_at_or_above_target_keeps_original_lock() {
        let project = make_project();
        let original_lock = std::fs::read(project.path().join("uv.lock")).unwrap();
        let program = repo_path("tests/fixtures/uv_stub/success/uv");

        let outcome = UvLockAdapter::simulate_upgrade_to_with(
            program.as_os_str(),
            "requests",
            "2.32.0",
            project.path(),
        )
        .await
        .unwrap();

        // The stub resolves 2.32.3, which is newer than the 2.32.0 target
        assert_eq!(
            outcome,
            TargetedSimulationOutcome::Resolved {
                resolved_version: "2.32.3".to_string()
            }
        );
        assert_eq!(
            std::fs::read(project.path().join("uv.lock")).unwrap(),
            original_lock
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_simulate_upgrade_to_matches_package_name_by_pep503() {
        let project = make_project();
        let program = repo_path("tests/fixtures/uv_stub/success/uv");
        let outcome = UvLockAdapter::simulate_upgrade_to_with(
            program.as_os_str(),
            "Requests",
            "2.32.3",
            project.path(),
        )
        .await
        .unwrap();
        assert_eq!(
            outcome,
            TargetedSimulationOutcome::Resolved {
                resolved_version: "2.32.3".to_string()
            }
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_simulate_upgrade_to_older_than_target_is_resolution_failure() {
        let project = make_project();
        let program = repo_path("tests/fixtures/uv_stub/success/uv");
        let outcome = UvLockAdapter::simulate_upgrade_to_with(
            program.as_os_str(),
            "requests",
            "2.33.0",
            project.path(),
        )
        .await
        .unwrap();
        match outcome {
            TargetedSimulationOutcome::ResolutionFailed { reason } => {
                assert!(reason.contains("older than target 2.33.0"), "{}", reason)
            }
            other => panic!("expected ResolutionFailed, got {:?}", other),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_simulate_upgrade_to_package_missing_from_lock_is_resolution_failure() {
        let project = make_project();
        let program = repo_path("tests/fixtures/uv_stub/success/uv");
        let outcome = UvLockAdapter::simulate_upgrade_to_with(
            program.as_os_str(),
            "urllib4",
            "1.0",
            project.path(),
        )
        .await
        .unwrap();
        match outcome {
            TargetedSimulationOutcome::ResolutionFailed { reason } => {
                assert!(reason.contains("not present"), "{}", reason)
            }
            other => panic!("expected ResolutionFailed, got {:?}", other),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_simulate_upgrade_to_conflict_captures_uv_stderr() {
        let project = make_project();
        let program = repo_path("tests/fixtures/uv_stub/conflict/uv");
        let outcome = UvLockAdapter::simulate_upgrade_to_with(
            program.as_os_str(),
            "requests",
            "2.31.0",
            project.path(),
        )
        .await
        .unwrap();
        match outcome {
            TargetedSimulationOutcome::ResolutionFailed { reason } => {
                assert!(reason.contains("unsatisfiable"), "{}", reason)
            }
            other => panic!("expected ResolutionFailed, got {:?}", other),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_simulate_upgrade_to_missing_pyproject_is_error() {
        let project = tempfile::TempDir::new().unwrap();
        let program = repo_path("tests/fixtures/uv_stub/success/uv");
        let result = UvLockAdapter::simulate_upgrade_to_with(
            program.as_os_str(),
            "requests",
            "2.32.0",
            project.path(),
        )
        .await;
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("pyproject.toml not found"));
    }

    // Real `uv` (needs network access to PyPI, so these fail on an offline
    // machine that has `uv` installed); skipped when `uv` is not on PATH,
    // matching the `src/cli/runner.rs` precedent. CI runners do not install
    // `uv`, so the stub-based tests above are the deterministic ones.

    #[tokio::test]
    async fn test_simulate_upgrade_to_real_uv_resolves_suggest_fix_project() {
        if !real_uv_available() {
            return;
        }
        let project = repo_path("examples/suggest-fix-project");
        let original_lock = std::fs::read(project.join("uv.lock")).unwrap();

        let outcome = UvLockAdapter::new()
            .simulate_upgrade_to("requests", "2.32.0", &project)
            .await
            .unwrap();

        match outcome {
            TargetedSimulationOutcome::Resolved { resolved_version } => {
                let resolved = Version::from_str(&resolved_version).unwrap();
                assert!(resolved >= Version::from_str("2.32.0").unwrap());
            }
            other => panic!("expected Resolved, got {:?}", other),
        }
        assert_eq!(
            std::fs::read(project.join("uv.lock")).unwrap(),
            original_lock
        );
    }

    #[tokio::test]
    async fn test_simulate_upgrade_to_real_uv_conflict_in_sample_project() {
        if !real_uv_available() {
            return;
        }
        // sample-project pins requests==2.25.0, so 2.31.0 is unsatisfiable
        let project = repo_path("examples/sample-project");
        let outcome = UvLockAdapter::new()
            .simulate_upgrade_to("requests", "2.31.0", &project)
            .await
            .unwrap();
        match outcome {
            TargetedSimulationOutcome::ResolutionFailed { reason } => {
                assert!(reason.contains("unsatisfiable"), "{}", reason)
            }
            other => panic!("expected ResolutionFailed, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_simulate_upgrade_to_real_uv_resolves_workspace_root() {
        if !real_uv_available() {
            return;
        }
        let project = repo_path("examples/workspace");
        let original_lock = std::fs::read(project.join("uv.lock")).unwrap();

        let outcome = UvLockAdapter::new()
            .simulate_upgrade_to("starlette", "1.0.0", &project)
            .await
            .unwrap();

        assert!(
            matches!(outcome, TargetedSimulationOutcome::Resolved { .. }),
            "{outcome:?}"
        );
        assert_eq!(
            std::fs::read(project.join("uv.lock")).unwrap(),
            original_lock
        );
    }
}
