/// End-to-end tests for the CLI
use std::path::PathBuf;
use uv_sbom::prelude::*;

// Exit code tests for CLI
mod exit_code_tests {
    use assert_cmd::cargo::cargo_bin_cmd;

    /// Exit code 0: Success - normal execution (disable CVE check to avoid network calls)
    #[test]
    fn test_exit_code_success() {
        cargo_bin_cmd!("uv-sbom")
            .args(["-p", "tests/fixtures/sample-project", "--no-check-cve"])
            .assert()
            .code(0);
    }

    /// Exit code 0: --help should return success
    #[test]
    fn test_exit_code_help() {
        cargo_bin_cmd!("uv-sbom").arg("--help").assert().code(0);
    }

    /// Exit code 0: --version should return success
    #[test]
    fn test_exit_code_version() {
        cargo_bin_cmd!("uv-sbom").arg("--version").assert().code(0);
    }

    /// Exit code 2: Invalid arguments
    #[test]
    fn test_exit_code_invalid_argument() {
        cargo_bin_cmd!("uv-sbom")
            .arg("--invalid-option")
            .assert()
            .code(2);
    }

    /// Exit code 2: Invalid format value
    #[test]
    fn test_exit_code_invalid_format() {
        cargo_bin_cmd!("uv-sbom")
            .args(["-f", "invalid_format"])
            .assert()
            .code(2);
    }

    /// Exit code 3: Application error - non-existent project path
    #[test]
    fn test_exit_code_application_error_nonexistent_path() {
        cargo_bin_cmd!("uv-sbom")
            .args(["-p", "/nonexistent/path/that/does/not/exist"])
            .assert()
            .code(3);
    }

    /// Exit code 3: Application error - path is a file, not a directory
    #[test]
    fn test_exit_code_application_error_file_not_directory() {
        cargo_bin_cmd!("uv-sbom")
            .args(["-p", "Cargo.toml"])
            .assert()
            .code(3);
    }
}

#[tokio::test]
async fn test_e2e_json_format() {
    // Use the sample project fixture
    let project_path = PathBuf::from("tests/fixtures/sample-project");

    let lockfile_reader = FileSystemReader::new();
    let project_config_reader = FileSystemReader::new();
    // Note: This test uses MockLicenseRepository to avoid network calls in tests
    // In real usage, PyPiLicenseRepository would be used
    let license_repository = create_test_license_repository();
    let progress_reporter = StderrProgressReporter::new(uv_sbom::i18n::Locale::En);

    let use_case: GenerateSbomUseCase<_, _, _, _, (), (), ()> = GenerateSbomUseCase::new(
        RequiredPorts {
            lockfile_reader,
            project_config_reader,
            license_repository,
            progress_reporter,
        },
        OptionalPorts::default(),
        uv_sbom::i18n::Locale::En,
    );

    let request = SbomRequest::builder()
        .project_path(project_path)
        .build()
        .unwrap();
    let result = use_case.execute(request).await;

    assert!(result.is_ok());
    let response = result.unwrap();

    // Build read model and format as JSON
    let applied_group_filter = response.applied_group_filter;
    let check_results = uv_sbom::application::dto::CheckResults {
        vulnerability_check_result: response.vulnerability_check_result,
        license_compliance_result: response.license_compliance_result,
        baseline_suppressed_count: response.baseline_suppressed_count,
        ..Default::default()
    };
    let read_model = uv_sbom::application::read_models::SbomReadModelBuilder::build_with_project(
        response.enriched_packages,
        &response.metadata,
        response.dependency_graph.as_ref(),
        None,
        None,
        &check_results,
        &applied_group_filter,
        uv_sbom::application::read_models::GenerationContext::default(),
    );
    let formatter = CycloneDxFormatter::new();
    let json_output = formatter.format(&read_model);

    assert!(json_output.is_ok());
    let json = json_output.unwrap();

    // Verify JSON structure
    assert!(json.contains("\"bomFormat\": \"CycloneDX\""));
    assert!(json.contains("\"specVersion\": \"1.7\""));
    assert!(json.contains("requests"));
    assert!(json.contains("urllib3"));
}

#[tokio::test]
async fn test_e2e_markdown_format() {
    let project_path = PathBuf::from("tests/fixtures/sample-project");

    let lockfile_reader = FileSystemReader::new();
    let project_config_reader = FileSystemReader::new();
    let license_repository = create_test_license_repository();
    let progress_reporter = StderrProgressReporter::new(uv_sbom::i18n::Locale::En);

    let use_case: GenerateSbomUseCase<_, _, _, _, (), (), ()> = GenerateSbomUseCase::new(
        RequiredPorts {
            lockfile_reader,
            project_config_reader,
            license_repository,
            progress_reporter,
        },
        OptionalPorts::default(),
        uv_sbom::i18n::Locale::En,
    );

    let request = SbomRequest::builder()
        .project_path(project_path)
        .include_dependency_info(true)
        .build()
        .unwrap();
    let result = use_case.execute(request).await;

    assert!(result.is_ok());
    let response = result.unwrap();

    // Build read model and format as Markdown
    let applied_group_filter = response.applied_group_filter;
    let check_results = uv_sbom::application::dto::CheckResults {
        vulnerability_check_result: response.vulnerability_check_result,
        license_compliance_result: response.license_compliance_result,
        baseline_suppressed_count: response.baseline_suppressed_count,
        ..Default::default()
    };
    let read_model = uv_sbom::application::read_models::SbomReadModelBuilder::build_with_project(
        response.enriched_packages,
        &response.metadata,
        response.dependency_graph.as_ref(),
        None,
        None,
        &check_results,
        &applied_group_filter,
        uv_sbom::application::read_models::GenerationContext::default(),
    );
    let formatter = MarkdownFormatter::new(uv_sbom::i18n::Locale::En);
    let markdown_output = formatter.format(&read_model);

    assert!(markdown_output.is_ok());
    let markdown = markdown_output.unwrap();

    // Verify Markdown structure
    assert!(markdown.contains("# Software Bill of Materials (SBOM)"));
    assert!(markdown.contains("## Component Inventory"));
    assert!(markdown.contains("## Direct Dependencies"));
    assert!(markdown.contains("## Transitive Dependencies"));
    assert!(markdown.contains("requests"));
}

#[tokio::test]
async fn test_e2e_sarif_format() {
    let project_path = PathBuf::from("tests/fixtures/sample-project");

    let lockfile_reader = FileSystemReader::new();
    let project_config_reader = FileSystemReader::new();
    let license_repository = create_test_license_repository();
    let progress_reporter = StderrProgressReporter::new(uv_sbom::i18n::Locale::En);

    let use_case: GenerateSbomUseCase<_, _, _, _, (), (), ()> = GenerateSbomUseCase::new(
        RequiredPorts {
            lockfile_reader,
            project_config_reader,
            license_repository,
            progress_reporter,
        },
        OptionalPorts::default(),
        uv_sbom::i18n::Locale::En,
    );

    let request = SbomRequest::builder()
        .project_path(project_path)
        .build()
        .unwrap();
    let result = use_case.execute(request).await;

    assert!(result.is_ok());
    let response = result.unwrap();

    let applied_group_filter = response.applied_group_filter;
    let check_results = uv_sbom::application::dto::CheckResults {
        vulnerability_check_result: response.vulnerability_check_result,
        license_compliance_result: response.license_compliance_result,
        baseline_suppressed_count: response.baseline_suppressed_count,
        ..Default::default()
    };
    let read_model = uv_sbom::application::read_models::SbomReadModelBuilder::build_with_project(
        response.enriched_packages,
        &response.metadata,
        response.dependency_graph.as_ref(),
        None,
        None,
        &check_results,
        &applied_group_filter,
        uv_sbom::application::read_models::GenerationContext::default(),
    );
    let formatter = SarifFormatter::new("uv.lock");
    let sarif_output = formatter.format(&read_model);

    assert!(sarif_output.is_ok());
    let sarif = sarif_output.unwrap();

    // Verify SARIF 2.1.0 structure
    let json: serde_json::Value = serde_json::from_str(&sarif).expect("SARIF must be valid JSON");
    assert_eq!(json["version"], "2.1.0");
    assert!(json["$schema"]
        .as_str()
        .unwrap()
        .contains("sarif-schema-2.1.0"));
    assert!(json["runs"].is_array());
    assert_eq!(json["runs"][0]["tool"]["driver"]["name"], "uv-sbom");
    assert!(json["runs"][0]["results"].is_array());
}

#[tokio::test]
async fn test_e2e_nonexistent_project() {
    let project_path = PathBuf::from("tests/fixtures/nonexistent");

    let lockfile_reader = FileSystemReader::new();
    let project_config_reader = FileSystemReader::new();
    let license_repository = create_test_license_repository();
    let progress_reporter = StderrProgressReporter::new(uv_sbom::i18n::Locale::En);

    let use_case: GenerateSbomUseCase<_, _, _, _, (), (), ()> = GenerateSbomUseCase::new(
        RequiredPorts {
            lockfile_reader,
            project_config_reader,
            license_repository,
            progress_reporter,
        },
        OptionalPorts::default(),
        uv_sbom::i18n::Locale::En,
    );

    let request = SbomRequest::builder()
        .project_path(project_path)
        .build()
        .unwrap();
    let result = use_case.execute(request).await;

    assert!(result.is_err());
}

#[tokio::test]
async fn test_e2e_package_count() {
    let project_path = PathBuf::from("tests/fixtures/sample-project");

    let lockfile_reader = FileSystemReader::new();
    let project_config_reader = FileSystemReader::new();
    let license_repository = create_test_license_repository();
    let progress_reporter = StderrProgressReporter::new(uv_sbom::i18n::Locale::En);

    let use_case: GenerateSbomUseCase<_, _, _, _, (), (), ()> = GenerateSbomUseCase::new(
        RequiredPorts {
            lockfile_reader,
            project_config_reader,
            license_repository,
            progress_reporter,
        },
        OptionalPorts::default(),
        uv_sbom::i18n::Locale::En,
    );

    let request = SbomRequest::builder()
        .project_path(project_path)
        .include_dependency_info(true)
        .build()
        .unwrap();
    let result = use_case.execute(request).await;

    assert!(result.is_ok());
    let response = result.unwrap();

    // Should have 5 packages: sample-project, requests, urllib3, charset-normalizer, idna, certifi
    assert_eq!(response.enriched_packages.len(), 6);

    // Verify dependency graph structure
    let graph = response
        .dependency_graph
        .expect("Dependency graph should be present");
    assert_eq!(graph.direct_dependency_count(), 1); // Only requests
    assert!(graph.transitive_dependency_count() > 0); // requests has transitive deps
}

#[tokio::test]
async fn test_e2e_exclude_single_package() {
    let project_path = PathBuf::from("tests/fixtures/sample-project");

    let lockfile_reader = FileSystemReader::new();
    let project_config_reader = FileSystemReader::new();
    let license_repository = create_test_license_repository();
    let progress_reporter = StderrProgressReporter::new(uv_sbom::i18n::Locale::En);

    let use_case: GenerateSbomUseCase<_, _, _, _, (), (), ()> = GenerateSbomUseCase::new(
        RequiredPorts {
            lockfile_reader,
            project_config_reader,
            license_repository,
            progress_reporter,
        },
        OptionalPorts::default(),
        uv_sbom::i18n::Locale::En,
    );

    // Exclude urllib3
    let request = SbomRequest::builder()
        .project_path(project_path)
        .exclude_patterns(vec!["urllib3".to_string()])
        .build()
        .unwrap();
    let result = use_case.execute(request).await;

    assert!(result.is_ok());
    let response = result.unwrap();

    // Should have 5 packages (6 - 1 excluded)
    assert_eq!(response.enriched_packages.len(), 5);

    // Verify urllib3 is not in the result
    assert!(!response
        .enriched_packages
        .iter()
        .any(|p| p.package.name() == "urllib3"));
}

#[tokio::test]
async fn test_e2e_exclude_multiple_packages() {
    let project_path = PathBuf::from("tests/fixtures/sample-project");

    let lockfile_reader = FileSystemReader::new();
    let project_config_reader = FileSystemReader::new();
    let license_repository = create_test_license_repository();
    let progress_reporter = StderrProgressReporter::new(uv_sbom::i18n::Locale::En);

    let use_case: GenerateSbomUseCase<_, _, _, _, (), (), ()> = GenerateSbomUseCase::new(
        RequiredPorts {
            lockfile_reader,
            project_config_reader,
            license_repository,
            progress_reporter,
        },
        OptionalPorts::default(),
        uv_sbom::i18n::Locale::En,
    );

    // Exclude urllib3 and certifi
    let request = SbomRequest::builder()
        .project_path(project_path)
        .exclude_patterns(vec!["urllib3".to_string(), "certifi".to_string()])
        .build()
        .unwrap();
    let result = use_case.execute(request).await;

    assert!(result.is_ok());
    let response = result.unwrap();

    // Should have 4 packages (6 - 2 excluded)
    assert_eq!(response.enriched_packages.len(), 4);

    // Verify excluded packages are not in the result
    assert!(!response
        .enriched_packages
        .iter()
        .any(|p| p.package.name() == "urllib3"));
    assert!(!response
        .enriched_packages
        .iter()
        .any(|p| p.package.name() == "certifi"));
}

#[tokio::test]
async fn test_e2e_exclude_with_wildcard() {
    let project_path = PathBuf::from("tests/fixtures/sample-project");

    let lockfile_reader = FileSystemReader::new();
    let project_config_reader = FileSystemReader::new();
    let license_repository = create_test_license_repository();
    let progress_reporter = StderrProgressReporter::new(uv_sbom::i18n::Locale::En);

    let use_case: GenerateSbomUseCase<_, _, _, _, (), (), ()> = GenerateSbomUseCase::new(
        RequiredPorts {
            lockfile_reader,
            project_config_reader,
            license_repository,
            progress_reporter,
        },
        OptionalPorts::default(),
        uv_sbom::i18n::Locale::En,
    );

    // Exclude packages starting with "char"
    let request = SbomRequest::builder()
        .project_path(project_path)
        .exclude_patterns(vec!["char*".to_string()])
        .build()
        .unwrap();
    let result = use_case.execute(request).await;

    assert!(result.is_ok());
    let response = result.unwrap();

    // Should have 5 packages (charset-normalizer excluded)
    assert_eq!(response.enriched_packages.len(), 5);

    // Verify charset-normalizer is not in the result
    assert!(!response
        .enriched_packages
        .iter()
        .any(|p| p.package.name() == "charset-normalizer"));
}

#[tokio::test]
async fn test_e2e_exclude_all_packages_error() {
    let project_path = PathBuf::from("tests/fixtures/sample-project");

    let lockfile_reader = FileSystemReader::new();
    let project_config_reader = FileSystemReader::new();
    let license_repository = create_test_license_repository();
    let progress_reporter = StderrProgressReporter::new(uv_sbom::i18n::Locale::En);

    let use_case: GenerateSbomUseCase<_, _, _, _, (), (), ()> = GenerateSbomUseCase::new(
        RequiredPorts {
            lockfile_reader,
            project_config_reader,
            license_repository,
            progress_reporter,
        },
        OptionalPorts::default(),
        uv_sbom::i18n::Locale::En,
    );

    // Exclude all packages with a pattern that matches everything
    let request = SbomRequest::builder()
        .project_path(project_path)
        .exclude_patterns(vec![
            "*requests*".to_string(),
            "*urllib3*".to_string(),
            "*charset*".to_string(),
            "*idna*".to_string(),
            "*certifi*".to_string(),
            "*sample*".to_string(),
        ])
        .build()
        .unwrap();
    let result = use_case.execute(request).await;

    // Should fail because all packages would be excluded
    assert!(result.is_err());
    let error = result.unwrap_err();
    assert!(error.to_string().contains("All"));
    assert!(error.to_string().contains("excluded"));
}

/// Test for issue #206: Excluding root project preserves dependency classification
///
/// When the root project is excluded using the -e flag, the dependency classification
/// (direct vs transitive) should be preserved. Previously, this would result in
/// 0 direct and 0 transitive dependencies because the dependency_map was also filtered.
#[tokio::test]
async fn test_e2e_exclude_root_project_preserves_dependency_classification() {
    let project_path = PathBuf::from("tests/fixtures/sample-project");

    let lockfile_reader = FileSystemReader::new();
    let project_config_reader = FileSystemReader::new();
    let license_repository = create_test_license_repository();
    let progress_reporter = StderrProgressReporter::new(uv_sbom::i18n::Locale::En);

    let use_case: GenerateSbomUseCase<_, _, _, _, (), (), ()> = GenerateSbomUseCase::new(
        RequiredPorts {
            lockfile_reader,
            project_config_reader,
            license_repository,
            progress_reporter,
        },
        OptionalPorts::default(),
        uv_sbom::i18n::Locale::En,
    );

    // Exclude the root project (sample-project) and request dependency info
    let request = SbomRequest::builder()
        .project_path(project_path)
        .include_dependency_info(true)
        .exclude_patterns(vec!["sample-project".to_string()])
        .build()
        .unwrap();
    let result = use_case.execute(request).await;

    assert!(result.is_ok());
    let response = result.unwrap();

    // Root project should be excluded from packages
    // Original: sample-project, requests, urllib3, charset-normalizer, idna, certifi = 6 packages
    // After excluding sample-project: 5 packages
    assert_eq!(response.enriched_packages.len(), 5);
    assert!(!response
        .enriched_packages
        .iter()
        .any(|p| p.package.name() == "sample-project"));

    // Dependency graph should be present
    assert!(response.dependency_graph.is_some());
    let graph = response.dependency_graph.unwrap();

    // Direct dependencies should be preserved (requests is the only direct dependency)
    assert_eq!(graph.direct_dependency_count(), 1);
    assert_eq!(graph.direct_dependencies()[0].as_str(), "requests");

    // Transitive dependencies should be preserved
    // requests depends on: charset-normalizer, idna, urllib3, certifi
    assert_eq!(graph.transitive_dependency_count(), 4);
}

/// Test that excluding root project still produces valid Markdown output
#[tokio::test]
async fn test_e2e_exclude_root_project_markdown_output() {
    let project_path = PathBuf::from("tests/fixtures/sample-project");

    let lockfile_reader = FileSystemReader::new();
    let project_config_reader = FileSystemReader::new();
    let license_repository = create_test_license_repository();
    let progress_reporter = StderrProgressReporter::new(uv_sbom::i18n::Locale::En);

    let use_case: GenerateSbomUseCase<_, _, _, _, (), (), ()> = GenerateSbomUseCase::new(
        RequiredPorts {
            lockfile_reader,
            project_config_reader,
            license_repository,
            progress_reporter,
        },
        OptionalPorts::default(),
        uv_sbom::i18n::Locale::En,
    );

    // Exclude the root project and request dependency info
    let request = SbomRequest::builder()
        .project_path(project_path)
        .include_dependency_info(true)
        .exclude_patterns(vec!["sample-project".to_string()])
        .build()
        .unwrap();
    let result = use_case.execute(request).await;

    assert!(result.is_ok());
    let response = result.unwrap();

    // Build read model and format as Markdown
    let applied_group_filter = response.applied_group_filter;
    let check_results = uv_sbom::application::dto::CheckResults {
        vulnerability_check_result: response.vulnerability_check_result,
        license_compliance_result: response.license_compliance_result,
        baseline_suppressed_count: response.baseline_suppressed_count,
        ..Default::default()
    };
    let read_model = uv_sbom::application::read_models::SbomReadModelBuilder::build_with_project(
        response.enriched_packages,
        &response.metadata,
        response.dependency_graph.as_ref(),
        None,
        None,
        &check_results,
        &applied_group_filter,
        uv_sbom::application::read_models::GenerationContext::default(),
    );
    let formatter = MarkdownFormatter::new(uv_sbom::i18n::Locale::En);
    let markdown_output = formatter.format(&read_model);

    assert!(markdown_output.is_ok());
    let markdown = markdown_output.unwrap();

    // Verify Markdown structure with dependency sections
    assert!(markdown.contains("# Software Bill of Materials (SBOM)"));
    assert!(markdown.contains("## Direct Dependencies"));
    assert!(markdown.contains("## Transitive Dependencies"));

    // Verify direct dependency is listed
    assert!(markdown.contains("requests"));

    // Verify transitive dependencies are listed
    assert!(markdown.contains("urllib3"));
    assert!(markdown.contains("certifi"));

    // Root project should NOT be in the output
    assert!(!markdown.contains("sample-project"));
}

// CLI `--lang` option tests
mod lang_option_tests {
    use assert_cmd::cargo::cargo_bin_cmd;
    use predicates::prelude::*;

    /// `--lang ja` produces Japanese section headers in stdout
    #[test]
    fn test_lang_ja_stdout_contains_japanese_section_headers() {
        cargo_bin_cmd!("uv-sbom")
            .args([
                "-p",
                "tests/fixtures/sample-project",
                "-f",
                "markdown",
                "--no-check-cve",
                "--lang",
                "ja",
            ])
            .assert()
            .code(0)
            .stdout(predicate::str::contains("直接依存パッケージ"))
            .stdout(predicate::str::contains("コンポーネント一覧"));
    }

    /// `--lang ja` produces Japanese table column headers in stdout
    #[test]
    fn test_lang_ja_stdout_contains_japanese_column_headers() {
        cargo_bin_cmd!("uv-sbom")
            .args([
                "-p",
                "tests/fixtures/sample-project",
                "-f",
                "markdown",
                "--no-check-cve",
                "--lang",
                "ja",
            ])
            .assert()
            .code(0)
            .stdout(predicate::str::contains("パッケージ"));
    }

    /// `--lang en` produces English section headers in stdout (regression guard)
    #[test]
    fn test_lang_en_stdout_contains_english_section_headers() {
        cargo_bin_cmd!("uv-sbom")
            .args([
                "-p",
                "tests/fixtures/sample-project",
                "-f",
                "markdown",
                "--no-check-cve",
                "--lang",
                "en",
            ])
            .assert()
            .code(0)
            .stdout(predicate::str::contains("Direct Dependencies"))
            .stdout(predicate::str::contains("Component Inventory"));
    }

    /// `--lang en` produces English table column headers in stdout (regression guard)
    #[test]
    fn test_lang_en_stdout_contains_english_column_headers() {
        cargo_bin_cmd!("uv-sbom")
            .args([
                "-p",
                "tests/fixtures/sample-project",
                "-f",
                "markdown",
                "--no-check-cve",
                "--lang",
                "en",
            ])
            .assert()
            .code(0)
            .stdout(predicate::str::contains("Package"));
    }

    /// Invalid `--lang` value returns exit code 2 and mentions supported languages
    #[test]
    fn test_lang_invalid_value_returns_error() {
        cargo_bin_cmd!("uv-sbom")
            .args(["--lang", "fr"])
            .assert()
            .code(2)
            .stderr(predicate::str::contains("Supported languages"));
    }
}

// `--suggest-fix` pre-flight warning i18n tests (#824)
//
// `resolve_suggest_fix` (src/cli/runner.rs) used to print two hardcoded English
// `eprintln!` warnings that bypassed the i18n catalog. These tests prove the
// warnings are now routed through `Messages` and localized for `--lang ja`.
//
// Unix-only: the `pyproject.toml`-missing branch is only reached when the `uv`
// CLI check passes first, and CI runners do not install `uv` by default, so a
// stub `uv` executable is placed first on PATH to make the `uv`-available branch
// deterministic regardless of whether the real `uv` CLI happens to be present on
// the test runner. Reproducing this PATH-shim trick portably on Windows (where
// `Command::new("uv")` does not resolve extension-less names the same way) is
// out of scope here; the underlying strings are still covered cross-platform by
// the unit tests in `src/i18n/`.
#[cfg(unix)]
mod suggest_fix_i18n_tests {
    use assert_cmd::cargo::cargo_bin_cmd;
    use predicates::prelude::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    /// `--suggest-fix --lang ja` against a project directory missing
    /// `pyproject.toml` prints the localized (Japanese) warning.
    #[test]
    fn test_suggest_fix_missing_pyproject_ja_localized() {
        // Stub `uv` executable so `resolve_suggest_fix`'s `uv --version` check
        // always succeeds, independent of the real test runner's PATH.
        let fake_bin_dir = TempDir::new().unwrap();
        let uv_stub_path = fake_bin_dir.path().join("uv");
        fs::write(&uv_stub_path, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&uv_stub_path, fs::Permissions::from_mode(0o755)).unwrap();

        // Empty project directory: no pyproject.toml (and no uv.lock, which is
        // fine — resolve_suggest_fix's warning fires before the lockfile is read).
        let project_dir = TempDir::new().unwrap();

        let existing_path = std::env::var("PATH").unwrap_or_default();
        let path_with_stub = format!("{}:{}", fake_bin_dir.path().display(), existing_path);

        cargo_bin_cmd!("uv-sbom")
            .args([
                "-p",
                project_dir.path().to_str().unwrap(),
                "--suggest-fix",
                "--lang",
                "ja",
            ])
            .env("PATH", path_with_stub)
            .assert()
            .stderr(predicate::str::contains(
                "⚠ --suggest-fix にはプロジェクトディレクトリに pyproject.toml が必要です。",
            ));
    }
}

/// End-to-end tests proving `DependencyAnalyzer`'s recursion-depth truncation
/// warning is routed through the i18n catalog rather than a hardcoded `eprintln!`
/// (Issue #830), mirroring Issue #826's `test_ignore_cve_warning_localized_ja`
/// pattern in `tests/e2e_config_file.rs`.
///
/// Both tests are `#[ignore]`d because `GenerateSbomUseCase::execute` always runs
/// license enrichment (Step 4) against the real PyPI API regardless of `--format`,
/// and this fixture's 151-package linear chain would otherwise make ~150 real
/// network requests on every default `cargo test` run.
mod dependency_chain_truncation_tests {
    use assert_cmd::cargo::cargo_bin_cmd;
    use std::fmt::Write as _;
    use std::fs;
    use tempfile::TempDir;

    /// Depth beyond `DependencyAnalyzer::MAX_RECURSION_DEPTH` (100) at which the
    /// chain `test-project -> pkg-0 -> pkg-1 -> ... -> pkg-{CHAIN_LEN - 1}` triggers
    /// the recursion-depth truncation guard.
    const CHAIN_LEN: usize = 150;

    /// Writes a `uv.lock` with a single linear dependency chain deep enough to trip
    /// `DependencyAnalyzer::MAX_RECURSION_DEPTH`.
    fn write_deep_chain_uv_lock(dir: &std::path::Path) {
        let mut uv_lock = String::from(
            r#"version = 1
requires-python = ">=3.8"

[[package]]
name = "test-project"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "pkg-0" },
]
"#,
        );

        for i in 0..CHAIN_LEN {
            let deps = if i + 1 < CHAIN_LEN {
                format!("dependencies = [\n    {{ name = \"pkg-{}\" }},\n]\n", i + 1)
            } else {
                String::new()
            };
            write!(
                uv_lock,
                r#"
[[package]]
name = "pkg-{i}"
version = "0.1.0"
source = {{ registry = "https://pypi.org/simple" }}
{deps}"#
            )
            .unwrap();
        }

        fs::write(dir.join("uv.lock"), uv_lock).unwrap();
    }

    fn write_pyproject_toml(dir: &std::path::Path) {
        let pyproject = r#"[project]
name = "test-project"
version = "0.1.0"
requires-python = ">=3.8"
dependencies = [
    "pkg-0",
]
"#;
        fs::write(dir.join("pyproject.toml"), pyproject).unwrap();
    }

    #[test]
    #[ignore = "requires network access to PyPI API for license fetching"]
    fn test_dependency_chain_truncation_warning_default_english() {
        let dir = TempDir::new().unwrap();
        write_deep_chain_uv_lock(dir.path());
        write_pyproject_toml(dir.path());

        let output = cargo_bin_cmd!("uv-sbom")
            .args([
                "-p",
                dir.path().to_str().unwrap(),
                "-f",
                "markdown",
                "--no-check-cve",
            ])
            .output()
            .unwrap();

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("Maximum recursion depth (100) reached for package 'pkg-100'"),
            "stderr did not contain the expected truncation warning: {stderr}"
        );
    }

    #[test]
    #[ignore = "requires network access to PyPI API for license fetching"]
    fn test_dependency_chain_truncation_warning_localized_ja() {
        let dir = TempDir::new().unwrap();
        write_deep_chain_uv_lock(dir.path());
        write_pyproject_toml(dir.path());

        let output = cargo_bin_cmd!("uv-sbom")
            .args([
                "-p",
                dir.path().to_str().unwrap(),
                "-f",
                "markdown",
                "--no-check-cve",
                "--lang",
                "ja",
            ])
            .output()
            .unwrap();

        let stderr = String::from_utf8_lossy(&output.stderr);
        // The truncation warning must be localized to Japanese, not the English text.
        assert!(
            stderr.contains("最大再帰深度 (100) に達しました（パッケージ: 'pkg-100'）"),
            "stderr did not contain the expected localized truncation warning: {stderr}"
        );
        assert!(!stderr.contains("Maximum recursion depth"));
    }
}

// Helper function to create a test license repository
// In real tests, we would use a mock to avoid network calls
fn create_test_license_repository() -> impl LicenseRepository + Clone {
    use std::collections::HashMap;

    // Type alias for license data: (license, license_expression, classifiers, description)
    type LicenseData = (Option<String>, Option<String>, Vec<String>, Option<String>);

    #[derive(Clone)]
    struct TestLicenseRepository {
        licenses: HashMap<String, LicenseData>,
    }

    impl TestLicenseRepository {
        fn new() -> Self {
            let mut licenses = HashMap::new();
            licenses.insert(
                "requests@2.31.0".to_string(),
                (
                    Some("Apache-2.0".to_string()),
                    None,
                    vec![],
                    Some("Python HTTP for Humans.".to_string()),
                ),
            );
            licenses.insert(
                "urllib3@2.1.0".to_string(),
                (
                    Some("MIT".to_string()),
                    None,
                    vec![],
                    Some("HTTP library with thread-safe connection pooling".to_string()),
                ),
            );
            licenses.insert(
                "charset-normalizer@3.3.2".to_string(),
                (
                    Some("MIT".to_string()),
                    None,
                    vec![],
                    Some("The Real First Universal Charset Detector".to_string()),
                ),
            );
            licenses.insert(
                "idna@3.6".to_string(),
                (
                    Some("BSD-3-Clause".to_string()),
                    None,
                    vec![],
                    Some("Internationalized Domain Names in Applications (IDNA)".to_string()),
                ),
            );
            licenses.insert(
                "certifi@2023.11.17".to_string(),
                (
                    Some("MPL-2.0".to_string()),
                    None,
                    vec![],
                    Some("Python package for providing Mozilla's CA Bundle.".to_string()),
                ),
            );
            Self { licenses }
        }
    }

    #[async_trait::async_trait]
    impl LicenseRepository for TestLicenseRepository {
        async fn fetch_license_info(
            &self,
            package_name: &str,
            version: &str,
        ) -> Result<(
            Option<String>,
            Option<String>,
            Vec<String>,
            Option<String>,
            Option<String>,
        )> {
            let key = format!("{}@{}", package_name, version);
            let base = self
                .licenses
                .get(&key)
                .cloned()
                .unwrap_or((None, None, vec![], None));
            Ok((base.0, base.1, base.2, base.3, None))
        }
    }

    TestLicenseRepository::new()
}

/// End-to-end tests for single-project `--exclude-groups` (#1005)
mod exclude_groups_tests {
    use std::fs;
    use std::process::Command;
    use tempfile::TempDir;

    /// Helper: run uv-sbom with given args, return (exit_code, stdout, stderr)
    fn run_uv_sbom(args: &[&str]) -> (i32, String, String) {
        let output = Command::new(env!("CARGO_BIN_EXE_uv-sbom"))
            .args(args)
            .output()
            .expect("Failed to execute uv-sbom");

        let exit_code = output.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        (exit_code, stdout, stderr)
    }

    /// Writes a single project whose `dev` and `lint` groups share the root
    /// `ruff`, plus its own `test = [pytest]` and `type-check = [mypy]` groups. The lockfile has no
    /// `[manifest.dependency-groups]`, so the groups come from the project
    /// package's `[package.dev-dependencies]`.
    fn single_project_with_shared_group_root() -> TempDir {
        let temp = TempDir::new().expect("failed to create temp dir");
        let root = temp.path();
        fs::write(
            root.join("pyproject.toml"),
            "[project]\nname = \"app\"\nversion = \"0.1.0\"\nrequires-python = \">=3.11\"\ndependencies = [\"requests\"]\n",
        )
        .unwrap();
        fs::write(
            root.join("uv.lock"),
            r#"version = 1
revision = 3
requires-python = ">=3.11"

[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "requests" }]

[package.dev-dependencies]
dev = [{ name = "ruff" }]
lint = [{ name = "ruff" }]
test = [{ name = "pytest" }]
type-check = [{ name = "mypy" }]

[[package]]
name = "mypy"
version = "1.10.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pytest"
version = "8.0.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "requests"
version = "2.31.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "ruff"
version = "0.4.0"
source = { registry = "https://pypi.org/simple" }
"#,
        )
        .unwrap();
        temp
    }

    fn sbom(temp: &TempDir, extra: &[&str]) -> String {
        let path = temp.path().to_str().unwrap();
        let mut args = vec!["-p", path, "--no-check-cve", "-f", "json"];
        args.extend_from_slice(extra);
        let (code, stdout, stderr) = run_uv_sbom(&args);
        assert_eq!(code, 0, "stderr: {stderr}");
        stdout
    }

    /// Without group flags the shared root is listed, so the exclusion tests
    /// below are not passing vacuously
    #[test]
    fn test_single_project_sbom_lists_shared_group_root() {
        let temp = single_project_with_shared_group_root();

        let sbom = sbom(&temp, &[]);
        assert!(sbom.contains("\"ruff\""));
        assert!(sbom.contains("\"pytest\""));
        assert!(sbom.contains("\"mypy\""));
    }

    /// Excluding `dev` keeps `ruff`, which the non-excluded `lint` group also lists
    #[test]
    fn test_single_project_exclude_groups_keeps_root_shared_with_kept_group() {
        let temp = single_project_with_shared_group_root();

        let sbom = sbom(&temp, &["--exclude-groups", "dev"]);
        assert!(sbom.contains("\"ruff\""), "lint still lists it");
        assert!(sbom.contains("\"requests\""));
    }

    /// Excluding every group that lists the shared root drops it
    #[test]
    fn test_single_project_excluding_every_listing_group_drops_shared_root() {
        for flags in [
            &["--exclude-groups", "dev,lint"][..],
            &["--production-only"][..],
        ] {
            let temp = single_project_with_shared_group_root();

            let sbom = sbom(&temp, flags);
            assert!(!sbom.contains("\"ruff\""), "{flags:?}");
            assert!(sbom.contains("\"requests\""), "{flags:?}");
        }
    }

    /// `--exclude-groups` names match the lockfile groups after PEP 735
    /// normalization: case and `-` / `_` / `.` are ignored (#1015)
    #[test]
    fn test_single_project_exclude_groups_matches_normalized_names() {
        let temp = single_project_with_shared_group_root();

        let sbom_ruff = sbom(&temp, &["--exclude-groups", "DEV,Lint"]);
        assert!(
            !sbom_ruff.contains("\"ruff\""),
            "both listing groups excluded"
        );
        assert!(sbom_ruff.contains("\"requests\""));

        for spelling in ["type_check", "Type.Check"] {
            let sbom = sbom(&temp, &["--exclude-groups", spelling]);
            assert!(!sbom.contains("\"mypy\""), "{spelling}");
            assert!(sbom.contains("\"pytest\""), "{spelling}");
        }
    }

    /// The config file's `exclude_groups` is normalized the same way (#1015)
    #[test]
    fn test_single_project_config_exclude_groups_matches_normalized_names() {
        let temp = single_project_with_shared_group_root();
        fs::write(
            temp.path().join("uv-sbom.config.yml"),
            "exclude_groups:\n  - Type_Check\n  - LINT\n  - Dev\n",
        )
        .unwrap();

        let sbom = sbom(&temp, &[]);
        assert!(!sbom.contains("\"mypy\""));
        assert!(!sbom.contains("\"ruff\""));
        assert!(sbom.contains("\"pytest\""));
        assert!(sbom.contains("\"requests\""));
    }
}

// Localized `--help` (#1190): the English output must stay byte-for-byte the
// output captured in `tests/fixtures/help/` before help strings moved from
// `Args` doc comments to `HelpMessages` (#1236).
mod help_output_tests {
    use assert_cmd::cargo::cargo_bin_cmd;

    const EN_SHORT: &str = include_str!("fixtures/help/en_short.txt");
    const EN_LONG: &str = include_str!("fixtures/help/en_long.txt");

    fn help_stdout(args: &[&str], env: &[(&str, &str)]) -> String {
        let mut cmd = cargo_bin_cmd!("uv-sbom");
        cmd.args(args).env_remove("LANG").env_remove("LC_MESSAGES");
        for (key, value) in env {
            cmd.env(key, value);
        }
        let output = cmd.output().expect("failed to run uv-sbom");
        assert!(
            output.status.success(),
            "help exited with {}",
            output.status
        );
        let stdout = String::from_utf8(output.stdout).expect("help output is not UTF-8");
        // clap takes the usage line's binary name from argv[0], which is
        // `uv-sbom.exe` on Windows; the fixtures hold the platform-neutral name.
        // Matched without the localized `Usage` heading so Japanese help is
        // normalized too.
        stdout.replacen(": uv-sbom.exe [OPTIONS]", ": uv-sbom [OPTIONS]", 1)
    }

    #[test]
    fn test_short_help_without_locale_matches_english_baseline() {
        assert_eq!(help_stdout(&["-h"], &[]), EN_SHORT);
    }

    #[test]
    fn test_long_help_without_locale_matches_english_baseline() {
        assert_eq!(help_stdout(&["--help"], &[]), EN_LONG);
    }

    #[test]
    fn test_long_help_follows_japanese_lang_env() {
        let out = help_stdout(&["--help"], &[("LANG", "ja_JP.UTF-8")]);
        assert_ne!(out, EN_LONG);
        assert!(out.contains("使い方: uv-sbom [OPTIONS]"), "{out}");
        assert!(out.contains("\nオプション:\n"), "{out}");
        assert!(
            out.contains("脆弱性チェックの深刻度しきい値（low/medium/high/critical）"),
            "{out}"
        );
    }

    #[test]
    fn test_short_help_follows_japanese_lc_messages_env() {
        let out = help_stdout(&["-h"], &[("LC_MESSAGES", "ja_JP.UTF-8")]);
        assert_ne!(out, EN_SHORT);
        assert!(out.contains("使い方: uv-sbom [OPTIONS]"), "{out}");
        assert!(out.contains("\nオプション:\n"), "{out}");
    }

    #[test]
    fn test_lang_ja_flag_selects_japanese_help() {
        let out = help_stdout(&["--lang", "ja", "-h"], &[]);
        assert!(out.contains("\nオプション:\n"), "{out}");
    }

    #[test]
    fn test_japanese_help_localizes_help_and_version_flags() {
        let short = help_stdout(&["-h"], &[("LANG", "ja_JP.UTF-8")]);
        assert!(
            short.contains("  -h, --help\n          ヘルプを表示（'--help' で詳細を表示）\n"),
            "{short}"
        );
        assert!(
            short.contains("  -V, --version\n          バージョンを表示\n"),
            "{short}"
        );
        let long = help_stdout(&["--help"], &[("LANG", "ja_JP.UTF-8")]);
        assert!(
            long.contains("  -h, --help\n          ヘルプを表示（'-h' で概要を表示）\n"),
            "{long}"
        );
        for out in [short, long] {
            assert!(!out.contains("Print help"), "{out}");
            assert!(!out.contains("Print version"), "{out}");
        }
    }

    #[test]
    fn test_version_flags_print_version_in_both_locales() {
        let expected = format!("uv-sbom {}\n", env!("CARGO_PKG_VERSION"));
        for env in [&[][..], &[("LANG", "ja_JP.UTF-8")][..]] {
            for flag in ["-V", "--version"] {
                assert_eq!(help_stdout(&[flag], env), expected, "{flag} {env:?}");
            }
        }
    }

    #[test]
    fn test_lang_en_overrides_japanese_system_locale_for_help() {
        assert_eq!(
            help_stdout(&["--lang", "en", "--help"], &[("LANG", "ja_JP.UTF-8")]),
            EN_LONG
        );
    }
}

// SARIF format wiring (#1315)
mod sarif_format_tests {
    use assert_cmd::cargo::cargo_bin_cmd;
    use predicates::prelude::*;
    use std::fs;
    use tempfile::TempDir;

    fn copy_project(src: &str) -> TempDir {
        let temp = TempDir::new().unwrap();
        let src_path = std::path::Path::new(src);
        for name in ["uv.lock", "pyproject.toml"] {
            let from = src_path.join(name);
            if from.exists() {
                fs::copy(&from, temp.path().join(name)).unwrap();
            }
        }
        temp
    }

    #[test]
    fn test_sarif_format_produces_valid_sarif_json() {
        let temp = copy_project("tests/fixtures/sample-project");
        let output = cargo_bin_cmd!("uv-sbom")
            .args([
                "-p",
                temp.path().to_str().unwrap(),
                "--no-check-cve",
                "--format",
                "sarif",
            ])
            .assert()
            .code(0)
            .get_output()
            .stdout
            .clone();

        let json: serde_json::Value =
            serde_json::from_slice(&output).expect("stdout must be valid JSON");
        assert_eq!(json["version"], "2.1.0");
        assert!(json["$schema"]
            .as_str()
            .unwrap()
            .contains("sarif-schema-2.1.0"));
        assert_eq!(json["runs"][0]["tool"]["driver"]["name"], "uv-sbom");
    }

    #[test]
    fn test_sarif_rejected_with_workspace() {
        cargo_bin_cmd!("uv-sbom")
            .args([
                "-p",
                "tests/fixtures/workspace",
                "--format",
                "sarif",
                "--workspace",
            ])
            .assert()
            .code(2)
            .stderr(predicate::str::contains(
                "SARIF format is not supported with --workspace",
            ));
    }

    #[test]
    fn test_sarif_rejected_with_diff() {
        let temp = copy_project("tests/fixtures/sample-project");
        cargo_bin_cmd!("uv-sbom")
            .args([
                "-p",
                temp.path().to_str().unwrap(),
                "--format",
                "sarif",
                "--diff",
                "HEAD",
            ])
            .assert()
            .code(2)
            .stderr(predicate::str::contains(
                "SARIF format is not supported with --diff",
            ));
    }

    #[test]
    fn test_sarif_rejected_with_incident() {
        let temp = copy_project("tests/fixtures/sample-project");
        cargo_bin_cmd!("uv-sbom")
            .args([
                "-p",
                temp.path().to_str().unwrap(),
                "--format",
                "sarif",
                "--incident",
                "CVE-2023-32681",
            ])
            .assert()
            .code(2)
            .stderr(predicate::str::contains(
                "SARIF format is not supported with --incident",
            ));
    }

    #[test]
    fn test_sarif_rejected_with_incident_localized_ja() {
        let temp = copy_project("tests/fixtures/sample-project");
        cargo_bin_cmd!("uv-sbom")
            .args([
                "-p",
                temp.path().to_str().unwrap(),
                "--format",
                "sarif",
                "--incident",
                "CVE-2023-32681",
                "--lang",
                "ja",
            ])
            .assert()
            .code(2)
            .stderr(predicate::str::contains(
                "SARIF形式は --incident と併用できません",
            ));
    }
}
