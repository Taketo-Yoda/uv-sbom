/// End-to-end tests for config file loading, CLI option merging, and CVE ignore functionality.
///
/// These tests exercise the full flow from config file on disk through CLI invocation
/// to correct output, using `assert_cmd` and `tempfile` for isolated test environments.
use assert_cmd::cargo::cargo_bin_cmd;
use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;

// ============================================================================
// Helper Functions
// ============================================================================

/// Create a minimal uv.lock file for testing.
fn write_uv_lock(dir: &std::path::Path) {
    let uv_lock = r#"version = 1
requires-python = ">=3.8"

[[package]]
name = "test-project"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "certifi" },
]

[[package]]
name = "certifi"
version = "2023.11.17"
source = { registry = "https://pypi.org/simple" }
wheels = [
    { url = "https://files.pythonhosted.org/packages/64/62/428ef076be88fa93716b576e4a01f919d25968913e817077a386fcbe4f42/certifi-2023.11.17-py3-none-any.whl", hash = "sha256:e036ab49d5b79556f99cfc2d9320b34cfbe5be05c5871b51de9329f0603b0474" },
]
"#;
    fs::write(dir.join("uv.lock"), uv_lock).unwrap();
}

/// Create a minimal pyproject.toml file for testing.
fn write_pyproject_toml(dir: &std::path::Path) {
    let pyproject = r#"[project]
name = "test-project"
version = "0.1.0"
requires-python = ">=3.8"
dependencies = [
    "certifi",
]
"#;
    fs::write(dir.join("pyproject.toml"), pyproject).unwrap();
}

/// Create a test project directory with uv.lock and pyproject.toml.
fn create_test_project(dir: &std::path::Path) {
    write_uv_lock(dir);
    write_pyproject_toml(dir);
}

/// Write a config file at the specified path.
fn write_config(path: &std::path::Path, content: &str) {
    fs::write(path, content).unwrap();
}

fn fixtures_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

// ============================================================================
// Config File Auto-Discovery Tests
// ============================================================================

mod auto_discovery_tests {
    use super::*;

    #[test]
    fn test_auto_discovery_applies_exclude_packages() {
        let dir = TempDir::new().unwrap();
        create_test_project(dir.path());

        // Config excludes certifi
        write_config(
            &dir.path().join("uv-sbom.config.yml"),
            r#"
exclude_packages:
  - certifi
"#,
        );

        // Run CLI and capture stdout (disable CVE check to avoid network calls)
        let output = cargo_bin_cmd!("uv-sbom")
            .args(["-p", dir.path().to_str().unwrap(), "--no-check-cve"])
            .output()
            .unwrap();

        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        // certifi should be excluded from output
        assert!(!stdout.contains("\"name\": \"certifi\""));
        // stderr should mention auto-discovery
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("Auto-discovered config file"));
    }

    #[test]
    fn test_auto_discovery_message_localized_to_japanese() {
        let dir = TempDir::new().unwrap();
        create_test_project(dir.path());

        write_config(
            &dir.path().join("uv-sbom.config.yml"),
            r#"
exclude_packages:
  - certifi
"#,
        );

        let output = cargo_bin_cmd!("uv-sbom")
            .args([
                "-p",
                dir.path().to_str().unwrap(),
                "--no-check-cve",
                "--lang",
                "ja",
            ])
            .output()
            .unwrap();

        assert!(output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("プロジェクトディレクトリ内の設定ファイルを自動検出しました。"));
    }

    #[test]
    fn test_auto_discovery_applies_format() {
        let dir = TempDir::new().unwrap();
        create_test_project(dir.path());

        write_config(
            &dir.path().join("uv-sbom.config.yml"),
            r#"
format: markdown
"#,
        );

        let output = cargo_bin_cmd!("uv-sbom")
            .args(["-p", dir.path().to_str().unwrap(), "--no-check-cve"])
            .output()
            .unwrap();

        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        // Markdown output should contain SBOM header
        assert!(stdout.contains("# Software Bill of Materials (SBOM)"));
    }

    #[test]
    fn test_auto_discovery_applies_format_sarif() {
        let dir = TempDir::new().unwrap();
        create_test_project(dir.path());

        write_config(
            &dir.path().join("uv-sbom.config.yml"),
            r#"
format: sarif
"#,
        );

        let output = cargo_bin_cmd!("uv-sbom")
            .args(["-p", dir.path().to_str().unwrap(), "--no-check-cve"])
            .output()
            .unwrap();

        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        let json: serde_json::Value =
            serde_json::from_str(&stdout).expect("config sarif should produce valid JSON");
        assert_eq!(json["version"], "2.1.0");
    }

    #[test]
    fn test_no_config_file_runs_normally() {
        let dir = TempDir::new().unwrap();
        create_test_project(dir.path());
        // No config file - should run with defaults

        let output = cargo_bin_cmd!("uv-sbom")
            .args(["-p", dir.path().to_str().unwrap(), "--no-check-cve"])
            .output()
            .unwrap();

        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        // Default format is JSON
        assert!(stdout.contains("\"bomFormat\": \"CycloneDX\""));
    }
}

// ============================================================================
// Unknown Config Field Warning Tests
// ============================================================================

mod unknown_field_tests {
    use super::*;

    #[test]
    fn test_unknown_field_warning_localized_to_english() {
        let dir = TempDir::new().unwrap();
        create_test_project(dir.path());

        write_config(
            &dir.path().join("uv-sbom.config.yml"),
            r#"
format: json
totally_unknown_field: true
"#,
        );

        let output = cargo_bin_cmd!("uv-sbom")
            .args(["-p", dir.path().to_str().unwrap(), "--no-check-cve"])
            .output()
            .unwrap();

        assert!(output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr
            .contains("Warning: Unknown config field 'totally_unknown_field' will be ignored."));
    }

    #[test]
    fn test_unknown_field_warning_localized_to_japanese() {
        let dir = TempDir::new().unwrap();
        create_test_project(dir.path());

        write_config(
            &dir.path().join("uv-sbom.config.yml"),
            r#"
format: json
totally_unknown_field: true
"#,
        );

        let output = cargo_bin_cmd!("uv-sbom")
            .args([
                "-p",
                dir.path().to_str().unwrap(),
                "--no-check-cve",
                "--lang",
                "ja",
            ])
            .output()
            .unwrap();

        assert!(output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("警告: 不明な設定項目 'totally_unknown_field' は無視されます。"));
    }
}

// ============================================================================
// Explicit Config Path (`--config`) Tests
// ============================================================================

mod explicit_config_tests {
    use super::*;

    #[test]
    fn test_explicit_config_path_loads_successfully() {
        let dir = TempDir::new().unwrap();
        create_test_project(dir.path());

        // Place config at a custom path (not auto-discovery name)
        let config_path = dir.path().join("custom-config.yml");
        write_config(
            &config_path,
            r#"
exclude_packages:
  - certifi
"#,
        );

        let output = cargo_bin_cmd!("uv-sbom")
            .args([
                "-p",
                dir.path().to_str().unwrap(),
                "-c",
                config_path.to_str().unwrap(),
                "--no-check-cve", // disable CVE check to avoid network calls
            ])
            .output()
            .unwrap();

        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        // Guard against an empty stdout trivially passing the exclusion check below
        assert!(stdout.contains("\"bomFormat\": \"CycloneDX\""));
        assert!(!stdout.contains("\"name\": \"certifi\""));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("Loaded config from:"));
    }

    #[test]
    fn test_explicit_config_nonexistent_file_error() {
        cargo_bin_cmd!("uv-sbom")
            .args([
                "-p",
                "tests/fixtures/sample-project",
                "-c",
                "nonexistent-config.yml",
            ])
            .assert()
            .code(3); // ApplicationError
    }
}

// ============================================================================
// CLI + Config Merge Tests
// ============================================================================

mod merge_tests {
    use super::*;

    #[test]
    fn test_cli_and_config_exclude_patterns_merged() {
        let dir = TempDir::new().unwrap();
        let sample_project = fixtures_path().join("sample-project");

        // Copy sample-project files (has 6 packages)
        fs::copy(sample_project.join("uv.lock"), dir.path().join("uv.lock")).unwrap();
        fs::copy(
            sample_project.join("pyproject.toml"),
            dir.path().join("pyproject.toml"),
        )
        .unwrap();

        // Config excludes certifi
        write_config(
            &dir.path().join("uv-sbom.config.yml"),
            r#"
exclude_packages:
  - certifi
"#,
        );

        // CLI also excludes urllib3 — both should be excluded (disable CVE check to avoid network calls)
        let output = cargo_bin_cmd!("uv-sbom")
            .args([
                "-p",
                dir.path().to_str().unwrap(),
                "-e",
                "urllib3",
                "--no-check-cve",
            ])
            .output()
            .unwrap();

        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(!stdout.contains("\"name\": \"certifi\""));
        assert!(!stdout.contains("\"name\": \"urllib3\""));
        // Other packages should still be present
        assert!(stdout.contains("\"name\": \"requests\""));
    }

    #[test]
    fn test_cli_format_overrides_config() {
        let dir = TempDir::new().unwrap();
        create_test_project(dir.path());

        // Config sets markdown format
        write_config(
            &dir.path().join("uv-sbom.config.yml"),
            r#"
format: markdown
"#,
        );

        // CLI explicitly requests JSON — should override config
        // Note: Since clap default is "json", we can't distinguish "user passed --format json"
        // from "default json". So we test the reverse: config=json, CLI=markdown
        let dir2 = TempDir::new().unwrap();
        create_test_project(dir2.path());
        write_config(
            &dir2.path().join("uv-sbom.config.yml"),
            r#"
format: json
"#,
        );

        let output = cargo_bin_cmd!("uv-sbom")
            .args([
                "-p",
                dir2.path().to_str().unwrap(),
                "-f",
                "markdown",
                "--no-check-cve",
            ])
            .output()
            .unwrap();

        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("# Software Bill of Materials (SBOM)"));
    }
}

// ============================================================================
// CVE Ignore via Config Tests
// ============================================================================

mod cve_ignore_config_tests {
    use super::*;

    #[test]
    #[ignore = "requires network access to OSV API"]
    fn test_ignore_cve_via_config_file() {
        let dir = TempDir::new().unwrap();

        // Copy vulnerable project files
        let vuln_project = fixtures_path().join("vulnerable_project");
        fs::copy(vuln_project.join("uv.lock"), dir.path().join("uv.lock")).unwrap();
        fs::copy(
            vuln_project.join("pyproject.toml"),
            dir.path().join("pyproject.toml"),
        )
        .unwrap();

        // Config ignores the known CVE
        write_config(
            &dir.path().join("uv-sbom.config.yml"),
            r#"
check_cve: true
ignore_cves:
  - id: CVE-2023-37920
    reason: "Test fixture - known false positive"
  - id: PYSEC-2023-135
    reason: "Test fixture - duplicate of CVE-2023-37920"
"#,
        );

        let output = cargo_bin_cmd!("uv-sbom")
            .args(["-p", dir.path().to_str().unwrap(), "-f", "markdown"])
            .output()
            .unwrap();

        // Should succeed because all CVEs are ignored
        assert!(
            output.status.success(),
            "Expected exit code 0 but got {}. stderr: {}",
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stderr)
        );

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("Ignored"));
    }

    #[test]
    #[ignore = "requires network access to OSV API"]
    fn test_ignore_cve_warning_localized_ja() {
        let dir = TempDir::new().unwrap();

        // Copy vulnerable project files
        let vuln_project = fixtures_path().join("vulnerable_project");
        fs::copy(vuln_project.join("uv.lock"), dir.path().join("uv.lock")).unwrap();
        fs::copy(
            vuln_project.join("pyproject.toml"),
            dir.path().join("pyproject.toml"),
        )
        .unwrap();

        // Config ignores the known CVE
        write_config(
            &dir.path().join("uv-sbom.config.yml"),
            r#"
check_cve: true
ignore_cves:
  - id: CVE-2023-37920
    reason: "Test fixture - known false positive"
  - id: PYSEC-2023-135
    reason: "Test fixture - duplicate of CVE-2023-37920"
"#,
        );

        let output = cargo_bin_cmd!("uv-sbom")
            .args([
                "-p",
                dir.path().to_str().unwrap(),
                "-f",
                "markdown",
                "--lang",
                "ja",
            ])
            .output()
            .unwrap();

        // Should succeed because all CVEs are ignored
        assert!(
            output.status.success(),
            "Expected exit code 0 but got {}. stderr: {}",
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stderr)
        );

        let stderr = String::from_utf8_lossy(&output.stderr);
        // The ignored-CVE warning must be localized to Japanese, not the English text
        assert!(stderr.contains("無視しました"));
        assert!(stderr.contains("CVE-2023-37920"));
        assert!(!stderr.contains("Ignored"));
    }

    #[test]
    #[ignore = "requires network access to OSV API"]
    fn test_ignore_cve_via_config_without_check_cve_key() {
        let dir = TempDir::new().unwrap();

        let vuln_project = fixtures_path().join("vulnerable_project");
        fs::copy(vuln_project.join("uv.lock"), dir.path().join("uv.lock")).unwrap();
        fs::copy(
            vuln_project.join("pyproject.toml"),
            dir.path().join("pyproject.toml"),
        )
        .unwrap();

        // Config only has ignore_cves (no check_cve)
        write_config(
            &dir.path().join("uv-sbom.config.yml"),
            r#"
ignore_cves:
  - id: CVE-2023-37920
  - id: PYSEC-2023-135
"#,
        );

        // No check_cve key in config — relies on default-on CVE checking
        let output = cargo_bin_cmd!("uv-sbom")
            .args(["-p", dir.path().to_str().unwrap(), "-f", "markdown"])
            .output()
            .unwrap();

        assert!(
            output.status.success(),
            "Expected exit code 0. stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

// ============================================================================
// CVE Ignore via CLI Tests
// ============================================================================

mod cve_ignore_cli_tests {
    use super::*;

    #[test]
    #[ignore = "requires network access to OSV API"]
    fn test_ignore_cve_via_cli_flag() {
        let project_path = fixtures_path().join("vulnerable_project");

        let output = cargo_bin_cmd!("uv-sbom")
            .args([
                "-p",
                project_path.to_str().unwrap(),
                "-i",
                "CVE-2023-37920",
                "-i",
                "PYSEC-2023-135",
                "-f",
                "markdown",
            ])
            .output()
            .unwrap();

        assert!(
            output.status.success(),
            "Expected exit code 0. stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("Ignored"));
    }

    #[test]
    #[ignore = "requires network access to OSV API"]
    fn test_ignore_cve_cli_and_config_merged() {
        let dir = TempDir::new().unwrap();

        let vuln_project = fixtures_path().join("vulnerable_project");
        fs::copy(vuln_project.join("uv.lock"), dir.path().join("uv.lock")).unwrap();
        fs::copy(
            vuln_project.join("pyproject.toml"),
            dir.path().join("pyproject.toml"),
        )
        .unwrap();

        // Config ignores one CVE
        write_config(
            &dir.path().join("uv-sbom.config.yml"),
            r#"
ignore_cves:
  - id: CVE-2023-37920
    reason: "Config reason"
"#,
        );

        // CLI ignores another CVE — both should be merged
        let output = cargo_bin_cmd!("uv-sbom")
            .args([
                "-p",
                dir.path().to_str().unwrap(),
                "-i",
                "PYSEC-2023-135",
                "-f",
                "markdown",
            ])
            .output()
            .unwrap();

        assert!(
            output.status.success(),
            "Expected exit code 0. stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    #[ignore = "requires network access to OSV API"]
    fn test_without_ignore_cve_detects_vulnerability() {
        let project_path = fixtures_path().join("vulnerable_project");

        // Without ignoring CVEs, vulnerable project should return exit code 1
        cargo_bin_cmd!("uv-sbom")
            .args(["-p", project_path.to_str().unwrap(), "-f", "markdown"])
            .assert()
            .code(1); // VulnerabilitiesDetected
    }
}

// ============================================================================
// Error Case Tests
// ============================================================================

mod error_tests {
    use super::*;

    #[test]
    fn test_invalid_yaml_syntax_error() {
        let dir = TempDir::new().unwrap();
        create_test_project(dir.path());

        write_config(
            &dir.path().join("uv-sbom.config.yml"),
            "invalid: yaml: [[[broken",
        );

        let output = cargo_bin_cmd!("uv-sbom")
            .args(["-p", dir.path().to_str().unwrap()])
            .output()
            .unwrap();

        assert_eq!(output.status.code(), Some(3)); // ApplicationError
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("Failed to parse config file"));
    }

    /// Same as `test_invalid_yaml_syntax_error`, but under `--lang ja`: the
    /// `ConfigError::ParseFailed` payload must render in Japanese, not just the
    /// surrounding error frame (#834).
    #[test]
    fn test_invalid_yaml_syntax_error_localized_to_japanese() {
        let dir = TempDir::new().unwrap();
        create_test_project(dir.path());

        write_config(
            &dir.path().join("uv-sbom.config.yml"),
            "invalid: yaml: [[[broken",
        );

        let output = cargo_bin_cmd!("uv-sbom")
            .args(["-p", dir.path().to_str().unwrap(), "--lang", "ja"])
            .output()
            .unwrap();

        assert_eq!(output.status.code(), Some(3)); // ApplicationError
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("設定ファイルの解析に失敗しました"),
            "stderr must contain the Japanese parse-failure message, got: {stderr}"
        );
        assert!(
            !stderr.contains("Failed to parse config file"),
            "English text must not leak through under --lang ja, got: {stderr}"
        );
    }

    #[test]
    fn test_empty_cve_id_validation_error() {
        let dir = TempDir::new().unwrap();
        create_test_project(dir.path());

        write_config(
            &dir.path().join("uv-sbom.config.yml"),
            r#"
ignore_cves:
  - id: ""
    reason: "empty id should fail"
"#,
        );

        let output = cargo_bin_cmd!("uv-sbom")
            .args(["-p", dir.path().to_str().unwrap()])
            .output()
            .unwrap();

        assert_eq!(output.status.code(), Some(3)); // ApplicationError
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("must not be empty"));
    }

    #[test]
    fn test_invalid_format_validation_error() {
        let dir = TempDir::new().unwrap();
        create_test_project(dir.path());
        write_config(&dir.path().join("uv-sbom.config.yml"), "format: xml\n");

        let output = cargo_bin_cmd!("uv-sbom")
            .args(["-p", dir.path().to_str().unwrap(), "--no-check-cve"])
            .output()
            .unwrap();

        assert_eq!(output.status.code(), Some(3)); // ApplicationError
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(
            "Invalid config: format must be one of: json, markdown, sarif. Got: \"xml\""
        ));
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(!stdout.contains("bomFormat"));
    }

    #[test]
    fn test_invalid_format_validation_error_localized_to_japanese() {
        let dir = TempDir::new().unwrap();
        create_test_project(dir.path());
        write_config(&dir.path().join("uv-sbom.config.yml"), "format: xml\n");

        let output = cargo_bin_cmd!("uv-sbom")
            .args([
                "-p",
                dir.path().to_str().unwrap(),
                "--no-check-cve",
                "--lang",
                "ja",
            ])
            .output()
            .unwrap();

        assert_eq!(output.status.code(), Some(3));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(
            "設定が不正です: format は json, markdown, sarif のいずれかである必要があります。指定値: \"xml\""
        ));
    }

    #[test]
    fn test_config_format_is_case_insensitive() {
        let dir = TempDir::new().unwrap();
        create_test_project(dir.path());
        write_config(&dir.path().join("uv-sbom.config.yml"), "format: MD\n");

        let output = cargo_bin_cmd!("uv-sbom")
            .args(["-p", dir.path().to_str().unwrap(), "--no-check-cve"])
            .output()
            .unwrap();

        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("# Software Bill of Materials (SBOM)"));
    }

    #[test]
    fn test_invalid_severity_threshold_validation_error() {
        let dir = TempDir::new().unwrap();
        create_test_project(dir.path());
        write_config(
            &dir.path().join("uv-sbom.config.yml"),
            "severity_threshold: HIHG\n",
        );

        let output = cargo_bin_cmd!("uv-sbom")
            .args(["-p", dir.path().to_str().unwrap(), "--no-check-cve"])
            .output()
            .unwrap();

        assert_eq!(output.status.code(), Some(3));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(
            "Invalid config: severity_threshold must be one of: low, medium, high, critical. Got: \"HIHG\""
        ));
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(!stdout.contains("bomFormat"));
    }

    #[test]
    fn test_invalid_severity_threshold_validation_error_localized_to_japanese() {
        let dir = TempDir::new().unwrap();
        create_test_project(dir.path());
        write_config(
            &dir.path().join("uv-sbom.config.yml"),
            "severity_threshold: HIHG\n",
        );

        let output = cargo_bin_cmd!("uv-sbom")
            .args([
                "-p",
                dir.path().to_str().unwrap(),
                "--no-check-cve",
                "--lang",
                "ja",
            ])
            .output()
            .unwrap();

        assert_eq!(output.status.code(), Some(3));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(
            "設定が不正です: severity_threshold は low, medium, high, critical のいずれかである必要があります。指定値: \"HIHG\""
        ));
    }

    #[test]
    fn test_config_severity_threshold_is_case_insensitive() {
        let dir = TempDir::new().unwrap();
        create_test_project(dir.path());
        write_config(
            &dir.path().join("uv-sbom.config.yml"),
            "severity_threshold: HIGH\n",
        );

        let output = cargo_bin_cmd!("uv-sbom")
            .args(["-p", dir.path().to_str().unwrap(), "--no-check-cve"])
            .output()
            .unwrap();

        assert!(output.status.success());
    }

    #[test]
    fn test_explicit_config_not_found_error() {
        let dir = TempDir::new().unwrap();
        create_test_project(dir.path());

        let missing_config = dir.path().join("does-not-exist.yml");

        let output = cargo_bin_cmd!("uv-sbom")
            .args([
                "-p",
                dir.path().to_str().unwrap(),
                "-c",
                missing_config.to_str().unwrap(),
            ])
            .output()
            .unwrap();

        assert_eq!(output.status.code(), Some(3)); // ApplicationError
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("Failed to read config file"));
    }

    #[test]
    fn test_invalid_yaml_via_explicit_config_error() {
        let dir = TempDir::new().unwrap();
        create_test_project(dir.path());

        let bad_config = dir.path().join("bad.yml");
        write_config(&bad_config, "not: valid: [yaml: syntax");

        cargo_bin_cmd!("uv-sbom")
            .args([
                "-p",
                dir.path().to_str().unwrap(),
                "-c",
                bad_config.to_str().unwrap(),
            ])
            .assert()
            .code(3);
    }

    #[test]
    fn test_whitespace_only_cve_id_error() {
        let dir = TempDir::new().unwrap();
        create_test_project(dir.path());

        write_config(
            &dir.path().join("uv-sbom.config.yml"),
            r#"
ignore_cves:
  - id: "   "
    reason: "whitespace only"
"#,
        );

        let output = cargo_bin_cmd!("uv-sbom")
            .args(["-p", dir.path().to_str().unwrap()])
            .output()
            .unwrap();

        assert_eq!(output.status.code(), Some(3));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("must not be empty"));
    }
}

// ============================================================================
// Default Format Deprecation Warning Tests (#1070)
// ============================================================================

mod format_default_warning_tests {
    use super::*;

    const WARNING_MARKER: &str = "will change to Markdown in v5.0.0";

    /// Runs uv-sbom against a fresh test project and returns (stdout, stderr).
    fn run_with(config: Option<&str>, extra_args: &[&str]) -> (String, String) {
        let dir = TempDir::new().unwrap();
        create_test_project(dir.path());
        if let Some(content) = config {
            write_config(&dir.path().join("uv-sbom.config.yml"), content);
        }

        let mut args = vec!["-p", dir.path().to_str().unwrap(), "--no-check-cve"];
        args.extend_from_slice(extra_args);
        let output = cargo_bin_cmd!("uv-sbom").args(&args).output().unwrap();

        assert!(output.status.success());
        (
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }

    #[test]
    fn test_warning_printed_when_format_defaulted() {
        let (stdout, stderr) = run_with(None, &[]);
        assert!(stderr.contains(WARNING_MARKER));
        assert!(stderr.contains("--format json"));
        // stdout is unchanged: still the JSON SBOM, no warning text
        assert!(stdout.contains("\"bomFormat\": \"CycloneDX\""));
        assert!(!stdout.contains(WARNING_MARKER));
    }

    #[test]
    fn test_warning_localized_to_japanese() {
        let (_, stderr) = run_with(None, &["--lang", "ja"]);
        assert!(stderr.contains("v5.0.0 でデフォルトの出力形式は Markdown に変更されます"));
    }

    #[test]
    fn test_warning_suppressed_by_cli_format_json() {
        let (_, stderr) = run_with(None, &["--format", "json"]);
        assert!(!stderr.contains(WARNING_MARKER));
    }

    #[test]
    fn test_warning_suppressed_by_cli_format_markdown() {
        let (_, stderr) = run_with(None, &["--format", "markdown"]);
        assert!(!stderr.contains(WARNING_MARKER));
    }

    #[test]
    fn test_warning_suppressed_by_cli_format_sarif() {
        let (_, stderr) = run_with(None, &["--format", "sarif"]);
        assert!(!stderr.contains(WARNING_MARKER));
    }

    #[test]
    fn test_warning_suppressed_by_config_format_json() {
        let (_, stderr) = run_with(Some("format: json\n"), &[]);
        assert!(!stderr.contains(WARNING_MARKER));
    }

    #[test]
    fn test_warning_suppressed_by_config_format_markdown() {
        let (_, stderr) = run_with(Some("format: markdown\n"), &[]);
        assert!(!stderr.contains(WARNING_MARKER));
    }

    #[test]
    fn test_warning_suppressed_by_config_format_sarif() {
        let (_, stderr) = run_with(Some("format: sarif\n"), &[]);
        assert!(!stderr.contains(WARNING_MARKER));
    }
}
