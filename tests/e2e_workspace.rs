/// End-to-end tests for workspace mode (--workspace flag)
mod workspace_tests {
    use assert_cmd::cargo::cargo_bin_cmd;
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

    /// Copies the workspace fixture into a temp directory and returns it.
    /// This is needed because workspace mode writes sbom.* files inside
    /// the fixture directories, which would pollute the source tree.
    fn setup_workspace_temp() -> TempDir {
        let temp = TempDir::new().expect("failed to create temp dir");
        let src = std::path::Path::new("tests/fixtures/workspace");

        // Copy uv.lock
        fs::copy(src.join("uv.lock"), temp.path().join("uv.lock")).unwrap();

        // Copy packages/api/
        let api_dir = temp.path().join("packages/api");
        fs::create_dir_all(&api_dir).unwrap();
        fs::copy(
            src.join("packages/api/pyproject.toml"),
            api_dir.join("pyproject.toml"),
        )
        .unwrap();

        // Copy packages/worker/
        let worker_dir = temp.path().join("packages/worker");
        fs::create_dir_all(&worker_dir).unwrap();
        fs::copy(
            src.join("packages/worker/pyproject.toml"),
            worker_dir.join("pyproject.toml"),
        )
        .unwrap();

        temp
    }

    /// --workspace generates sbom.json for each member
    #[test]
    fn test_workspace_generates_sbom_per_member() {
        let temp = setup_workspace_temp();

        cargo_bin_cmd!("uv-sbom")
            .args([
                "--workspace",
                "--path",
                temp.path().to_str().unwrap(),
                "--no-check-cve",
                "--format",
                "json",
            ])
            .assert()
            .code(0);

        assert!(
            temp.path().join("packages/api/sbom.json").exists(),
            "sbom.json must exist for member api"
        );
        assert!(
            temp.path().join("packages/worker/sbom.json").exists(),
            "sbom.json must exist for member worker"
        );
    }

    /// --workspace generates sbom.md for each member when --format markdown
    #[test]
    fn test_workspace_generates_markdown_sbom_per_member() {
        let temp = setup_workspace_temp();

        cargo_bin_cmd!("uv-sbom")
            .args([
                "--workspace",
                "--path",
                temp.path().to_str().unwrap(),
                "--no-check-cve",
                "--format",
                "markdown",
            ])
            .assert()
            .code(0);

        assert!(
            temp.path().join("packages/api/sbom.md").exists(),
            "sbom.md must exist for member api"
        );
        assert!(
            temp.path().join("packages/worker/sbom.md").exists(),
            "sbom.md must exist for member worker"
        );
    }

    /// Writes a minimal non-workspace uv.lock (no [manifest] section) into `dir`.
    fn write_non_workspace_lockfile(dir: &std::path::Path) {
        fs::write(
            dir.join("uv.lock"),
            r#"version = 1
requires-python = ">=3.11"

[[package]]
name = "my-project"
version = "1.0.0"
source = { virtual = "." }
"#,
        )
        .unwrap();
    }

    /// --workspace on a non-workspace directory exits with error, in English by default
    #[test]
    fn test_workspace_on_non_workspace_exits_with_error() {
        let temp = TempDir::new().unwrap();
        write_non_workspace_lockfile(temp.path());

        let (exit_code, _stdout, stderr) = run_uv_sbom(&[
            "--workspace",
            "--path",
            temp.path().to_str().unwrap(),
            "--no-check-cve",
        ]);

        assert_eq!(exit_code, 3);
        assert!(
            stderr.contains("No workspace members found. Is this a uv workspace?"),
            "stderr must contain the English no-workspace-members message, got: {stderr}"
        );
    }

    /// --workspace on a non-workspace directory under --lang ja localizes the error
    #[test]
    fn test_workspace_on_non_workspace_exits_with_error_ja() {
        let temp = TempDir::new().unwrap();
        write_non_workspace_lockfile(temp.path());

        let (exit_code, _stdout, stderr) = run_uv_sbom(&[
            "--workspace",
            "--path",
            temp.path().to_str().unwrap(),
            "--no-check-cve",
            "--lang",
            "ja",
        ]);

        assert_eq!(exit_code, 3);
        assert!(
            stderr.contains(
                "ワークスペースメンバーが見つかりません。これは uv ワークスペースですか？"
            ),
            "stderr must contain the Japanese no-workspace-members message, got: {stderr}"
        );
    }

    /// --workspace --output is mutually exclusive (clap should reject it)
    #[test]
    fn test_workspace_and_output_are_mutually_exclusive() {
        cargo_bin_cmd!("uv-sbom")
            .args([
                "--workspace",
                "--path",
                "tests/fixtures/workspace",
                "--output",
                "/tmp/sbom.json",
            ])
            .assert()
            .code(2);
    }

    /// --workspace with no checks enabled prints no aggregate summary section at all
    #[test]
    fn test_workspace_aggregate_summary_absent_when_no_checks_enabled() {
        let temp = setup_workspace_temp();

        let (exit_code, _stdout, stderr) = run_uv_sbom(&[
            "--workspace",
            "--path",
            temp.path().to_str().unwrap(),
            "--no-check-cve",
        ]);

        assert_eq!(exit_code, 0);
        assert!(
            stderr.contains("📦 Workspace SBOM Summary"),
            "existing per-member table must still print: {stderr}"
        );
        assert!(
            !stderr.contains("Workspace Aggregate Summary"),
            "no check was enabled, so no aggregate section should print: {stderr}"
        );
    }

    /// --workspace --check-license prints only the license violations line in the
    /// aggregate summary, not CVE/abandoned/non-PyPI/Python-incompatible lines
    #[test]
    fn test_workspace_aggregate_summary_shows_only_enabled_license_check() {
        let temp = setup_workspace_temp();

        let (exit_code, _stdout, stderr) = run_uv_sbom(&[
            "--workspace",
            "--path",
            temp.path().to_str().unwrap(),
            "--no-check-cve",
            "--check-license",
        ]);

        assert_eq!(exit_code, 0);
        assert!(
            stderr.contains("📊 Workspace Aggregate Summary"),
            "aggregate section must print when a check is enabled: {stderr}"
        );
        assert!(
            stderr.contains("Members with license policy violations: none"),
            "the fixture workspace has no third-party packages, so no violations: {stderr}"
        );
        assert!(
            !stderr.contains("Total actionable CVEs"),
            "CVE check was disabled via --no-check-cve, its line must be absent: {stderr}"
        );
        assert!(
            !stderr.contains("abandoned packages"),
            "abandoned check was not requested, its line must be absent: {stderr}"
        );
        assert!(
            !stderr.contains("non-PyPI packages"),
            "non-PyPI check was not requested, its line must be absent: {stderr}"
        );
        assert!(
            !stderr.contains("Python-incompatible"),
            "Python compatibility check was not requested, its line must be absent: {stderr}"
        );
    }

    /// --workspace --check-non-pypi prints only the non-PyPI packages line
    #[test]
    fn test_workspace_aggregate_summary_shows_only_enabled_non_pypi_check() {
        let temp = setup_workspace_temp();

        let (exit_code, _stdout, stderr) = run_uv_sbom(&[
            "--workspace",
            "--path",
            temp.path().to_str().unwrap(),
            "--no-check-cve",
            "--check-non-pypi",
        ]);

        assert_eq!(exit_code, 0);
        assert!(stderr.contains("📊 Workspace Aggregate Summary"));
        assert!(stderr.contains("Members with non-PyPI packages: none"));
        assert!(!stderr.contains("Total actionable CVEs"));
        assert!(!stderr.contains("license policy violations"));
    }

    /// --workspace with the CVE check enabled (the default) prints the total actionable
    /// CVE count summed across members
    #[test]
    fn test_workspace_aggregate_summary_shows_cve_total_by_default() {
        let temp = setup_workspace_temp();

        let (exit_code, _stdout, stderr) =
            run_uv_sbom(&["--workspace", "--path", temp.path().to_str().unwrap()]);

        assert_eq!(exit_code, 0);
        assert!(stderr.contains("📊 Workspace Aggregate Summary"));
        assert!(
            stderr.contains("Total actionable CVEs: 0"),
            "the fixture workspace has no third-party packages, so the total is 0: {stderr}"
        );
        assert!(!stderr.contains("license policy violations"));
    }

    /// Writes a workspace with members `a` (no dependencies) and `b`, where `b`
    /// depends on the single package `dep_name`, whose lockfile entry body
    /// (`version` and `source` lines) is `dep_entry` (#1277).
    fn workspace_with_member_b_dependency(dep_name: &str, dep_entry: &str) -> TempDir {
        let temp = TempDir::new().expect("failed to create temp dir");
        let root = temp.path();
        fs::write(
            root.join("pyproject.toml"),
            "[tool.uv.workspace]\nmembers = [\"packages/a\", \"packages/b\"]\n",
        )
        .unwrap();
        for name in ["a", "b"] {
            let dir = root.join("packages").join(name);
            fs::create_dir_all(&dir).unwrap();
            fs::write(
                dir.join("pyproject.toml"),
                format!("[project]\nname = \"{name}\"\nversion = \"0.1.0\"\n"),
            )
            .unwrap();
        }
        fs::write(
            root.join("uv.lock"),
            format!(
                r#"version = 1
revision = 3
requires-python = ">=3.11"

[manifest]
members = ["a", "b"]

[[package]]
name = "a"
version = "0.1.0"
source = {{ editable = "packages/a" }}

[[package]]
name = "b"
version = "0.1.0"
source = {{ editable = "packages/b" }}
dependencies = [{{ name = "{dep_name}" }}]

[[package]]
name = "{dep_name}"
{dep_entry}
"#
            ),
        )
        .unwrap();
        temp
    }

    /// [`workspace_with_member_b_dependency`] where `b` depends on a
    /// path-sourced package, with an `unknown: deny` license policy (#1277).
    ///
    /// The path package's license cannot be found on PyPI (a 404, or a
    /// connection error offline), so it is always unknown, and the policy makes
    /// it a license violation without depending on live registry data.
    fn workspace_with_unknown_license_member() -> TempDir {
        let temp = workspace_with_member_b_dependency(
            "uv-sbom-test-internal-lib",
            "version = \"1.0.0\"\nsource = { path = \"vendor/internal-lib\" }",
        );
        fs::write(
            temp.path().join("uv-sbom.config.yml"),
            "license_policy:\n  unknown: deny\n",
        )
        .unwrap();
        temp
    }

    /// --workspace exits 1 when a member has a license policy violation, after
    /// writing every member SBOM and the summaries (#1277)
    #[test]
    fn test_workspace_exits_1_when_member_has_license_violation() {
        let temp = workspace_with_unknown_license_member();

        let (exit_code, _stdout, stderr) = run_uv_sbom(&[
            "--workspace",
            "--path",
            temp.path().to_str().unwrap(),
            "--no-check-cve",
            "--check-license",
            "--format",
            "json",
        ]);

        assert_eq!(exit_code, 1, "{stderr}");
        for member in ["a", "b"] {
            assert!(
                temp.path()
                    .join(format!("packages/{member}/sbom.json"))
                    .exists(),
                "sbom.json must still be written for member {member}"
            );
        }
        assert!(
            stderr.contains("📦 Workspace SBOM Summary"),
            "summary table must still print: {stderr}"
        );
        assert!(
            stderr.contains("Members with license policy violations: b"),
            "aggregate summary must still print: {stderr}"
        );
    }

    /// --workspace exits 1 when a member depends on a package with a known CVE (#1277)
    #[test]
    #[ignore = "requires network access to OSV API"]
    fn test_workspace_exits_1_when_member_has_vulnerability() {
        // certifi 2023.7.22 has known advisories (see tests/fixtures/vulnerable_project).
        let temp = workspace_with_member_b_dependency(
            "certifi",
            "version = \"2023.7.22\"\nsource = { registry = \"https://pypi.org/simple\" }",
        );

        let (exit_code, _stdout, stderr) =
            run_uv_sbom(&["--workspace", "--path", temp.path().to_str().unwrap()]);

        assert_eq!(exit_code, 1, "{stderr}");
    }

    /// Writes a revision-3 workspace where member `b` declares a non-`dev`
    /// group (`lint = [black]`, `black -> click`) besides `dev = [mypy]` (#997).
    fn rev3_workspace_with_non_dev_group() -> TempDir {
        let temp = TempDir::new().expect("failed to create temp dir");
        let root = temp.path();
        fs::write(
            root.join("pyproject.toml"),
            "[tool.uv.workspace]\nmembers = [\"packages/a\", \"packages/b\"]\n",
        )
        .unwrap();
        for name in ["a", "b"] {
            let dir = root.join("packages").join(name);
            fs::create_dir_all(&dir).unwrap();
            fs::write(
                dir.join("pyproject.toml"),
                format!(
                    "[project]\nname = \"{name}\"\nversion = \"0.1.0\"\nrequires-python = \">=3.11\"\n"
                ),
            )
            .unwrap();
        }
        fs::write(
            root.join("uv.lock"),
            r#"version = 1
revision = 3
requires-python = ">=3.11"

[manifest]
members = ["a", "b"]

[[package]]
name = "a"
version = "0.1.0"
source = { editable = "packages/a" }

[[package]]
name = "b"
version = "0.1.0"
source = { editable = "packages/b" }

[package.dev-dependencies]
dev = [{ name = "mypy" }]
lint = [{ name = "black" }]

[[package]]
name = "black"
version = "24.1.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "click" }]

[[package]]
name = "click"
version = "8.1.7"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "mypy"
version = "1.8.0"
source = { registry = "https://pypi.org/simple" }
"#,
        )
        .unwrap();
        temp
    }

    /// Runs `--workspace` with `extra` args and returns member `b`'s sbom.json.
    fn member_b_sbom(temp: &TempDir, extra: &[&str]) -> String {
        let mut args = vec![
            "--workspace",
            "--path",
            temp.path().to_str().unwrap(),
            "--no-check-cve",
            "--format",
            "json",
        ];
        args.extend_from_slice(extra);
        let (exit_code, _stdout, stderr) = run_uv_sbom(&args);
        assert_eq!(exit_code, 0, "{stderr}");
        fs::read_to_string(temp.path().join("packages/b/sbom.json")).unwrap()
    }

    /// A member's SBOM lists packages from its non-`dev` groups (#997)
    #[test]
    fn test_workspace_member_sbom_includes_non_dev_group_packages() {
        let temp = rev3_workspace_with_non_dev_group();

        let sbom = member_b_sbom(&temp, &[]);
        assert!(sbom.contains("\"black\""), "lint group root must be listed");
        assert!(
            sbom.contains("\"click\""),
            "lint group subtree must be listed"
        );
        assert!(sbom.contains("\"mypy\""));
    }

    /// --exclude-groups drops a member's non-`dev` group in workspace mode (#997)
    #[test]
    fn test_workspace_exclude_groups_drops_non_dev_group_packages() {
        let temp = rev3_workspace_with_non_dev_group();

        let sbom = member_b_sbom(&temp, &["--exclude-groups", "lint"]);
        assert!(!sbom.contains("\"black\""));
        assert!(!sbom.contains("\"click\""));
        assert!(sbom.contains("\"mypy\""), "dev group is not excluded");
    }

    /// --exclude-groups matches a member's group after PEP 735 normalization (#1015)
    #[test]
    fn test_workspace_exclude_groups_matches_normalized_name() {
        let temp = rev3_workspace_with_non_dev_group();

        let sbom = member_b_sbom(&temp, &["--exclude-groups", "LINT"]);
        assert!(!sbom.contains("\"black\""));
        assert!(!sbom.contains("\"click\""));
        assert!(sbom.contains("\"mypy\""), "dev group is not excluded");
    }

    /// --production-only drops every group of a member in workspace mode (#997)
    #[test]
    fn test_workspace_production_only_drops_non_dev_group_packages() {
        let temp = rev3_workspace_with_non_dev_group();

        let sbom = member_b_sbom(&temp, &["--production-only"]);
        assert!(!sbom.contains("\"black\""));
        assert!(!sbom.contains("\"click\""));
        assert!(!sbom.contains("\"mypy\""));
    }

    /// Writes a workspace whose virtual root declares `[dependency-groups]`, so
    /// `uv.lock` has `[manifest.dependency-groups] docs = [sphinx]`, and whose
    /// member `b` declares its own `lint = [black]` group (#999).
    fn manifest_workspace_with_member_group() -> TempDir {
        manifest_workspace_with_member_lint_root("black")
    }

    /// [`manifest_workspace_with_member_group`] with `b`'s `lint` group rooted
    /// at `lint_root`; `"sphinx"` makes it share the manifest `docs` root (#1001).
    fn manifest_workspace_with_member_lint_root(lint_root: &str) -> TempDir {
        let temp = TempDir::new().expect("failed to create temp dir");
        let root = temp.path();
        fs::write(
            root.join("pyproject.toml"),
            "[tool.uv.workspace]\nmembers = [\"packages/a\", \"packages/b\"]\n\n[dependency-groups]\ndocs = [\"sphinx\"]\n",
        )
        .unwrap();
        for name in ["a", "b"] {
            let dir = root.join("packages").join(name);
            fs::create_dir_all(&dir).unwrap();
            fs::write(
                dir.join("pyproject.toml"),
                format!(
                    "[project]\nname = \"{name}\"\nversion = \"0.1.0\"\nrequires-python = \">=3.11\"\n"
                ),
            )
            .unwrap();
        }
        fs::write(
            root.join("uv.lock"),
            r#"version = 1
revision = 3
requires-python = ">=3.11"

[manifest]
members = ["a", "b"]

[manifest.dependency-groups]
docs = [{ name = "sphinx" }]

[[package]]
name = "a"
version = "0.1.0"
source = { editable = "packages/a" }

[[package]]
name = "b"
version = "0.1.0"
source = { editable = "packages/b" }
dependencies = [{ name = "requests" }]

[package.dev-dependencies]
lint = [{ name = "LINT_ROOT" }]

[[package]]
name = "black"
version = "24.1.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "requests"
version = "2.31.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "sphinx"
version = "7.2.6"
source = { registry = "https://pypi.org/simple" }
"#
            .replace("LINT_ROOT", lint_root),
        )
        .unwrap();
        temp
    }

    /// With manifest groups present, a member's own group is still listed by
    /// default, so the exclusion tests below are not passing vacuously (#999)
    #[test]
    fn test_workspace_manifest_groups_member_own_group_is_listed() {
        let temp = manifest_workspace_with_member_group();

        let sbom = member_b_sbom(&temp, &[]);
        assert!(sbom.contains("\"black\""));
        assert!(sbom.contains("\"requests\""));
    }

    /// --exclude-groups drops a member's own group when manifest groups exist (#999)
    #[test]
    fn test_workspace_manifest_groups_exclude_member_own_group() {
        let temp = manifest_workspace_with_member_group();

        let sbom = member_b_sbom(&temp, &["--exclude-groups", "lint"]);
        assert!(!sbom.contains("\"black\""));
        assert!(sbom.contains("\"requests\""), "runtime dep is kept");
    }

    /// --production-only drops a member's own group when manifest groups exist (#999)
    #[test]
    fn test_workspace_manifest_groups_production_only_drops_member_own_group() {
        let temp = manifest_workspace_with_member_group();

        let sbom = member_b_sbom(&temp, &["--production-only"]);
        assert!(!sbom.contains("\"black\""));
        assert!(sbom.contains("\"requests\""), "runtime dep is kept");
    }

    /// Excluding the manifest group `docs` keeps `sphinx` in `b`, whose own
    /// non-excluded `lint` group also lists it (#1001)
    #[test]
    fn test_workspace_exclude_manifest_group_keeps_root_shared_with_member_group() {
        let temp = manifest_workspace_with_member_lint_root("sphinx");

        let sbom = member_b_sbom(&temp, &["--exclude-groups", "docs"]);
        assert!(sbom.contains("\"sphinx\""), "b's lint group still lists it");
        assert!(sbom.contains("\"requests\""));
    }

    /// The inverse: excluding `lint` keeps `sphinx`, which `docs` still lists (#1001)
    #[test]
    fn test_workspace_exclude_member_group_keeps_root_shared_with_manifest_group() {
        let temp = manifest_workspace_with_member_lint_root("sphinx");

        let sbom = member_b_sbom(&temp, &["--exclude-groups", "lint"]);
        assert!(sbom.contains("\"sphinx\""));
    }

    /// Excluding every group that lists the shared root drops it (#1001)
    #[test]
    fn test_workspace_excluding_every_group_drops_shared_root() {
        for flags in [
            &["--exclude-groups", "docs,lint"][..],
            &["--production-only"][..],
        ] {
            let temp = manifest_workspace_with_member_lint_root("sphinx");

            let sbom = member_b_sbom(&temp, flags);
            assert!(!sbom.contains("\"sphinx\""), "{flags:?}");
            assert!(sbom.contains("\"requests\""), "{flags:?}");
        }
    }

    // --- Virtual root [dependency-groups] warning (#1009) ---

    const ROOT_GROUPS_WARNING_EN: &str =
        "Workspace root dependency group(s) not covered by any member SBOM";
    const ROOT_GROUPS_WARNING_JA: &str =
        "どのメンバーの SBOM にも含まれないワークスペースルートの依存グループ";

    /// Runs `--workspace` on `temp` with `extra` args; returns (stdout, stderr).
    fn run_workspace(temp: &TempDir, extra: &[&str]) -> (String, String) {
        let mut args = vec![
            "--workspace",
            "--path",
            temp.path().to_str().unwrap(),
            "--no-check-cve",
            "--format",
            "json",
        ];
        args.extend_from_slice(extra);
        let (exit_code, stdout, stderr) = run_uv_sbom(&args);
        assert_eq!(exit_code, 0, "{stderr}");
        (stdout, stderr)
    }

    /// A virtual root's group is named on stderr, never on stdout or in an SBOM;
    /// a member's own group is not named
    #[test]
    fn test_workspace_warns_about_uncovered_virtual_root_groups() {
        let temp = manifest_workspace_with_member_group();

        let (stdout, stderr) = run_workspace(&temp, &[]);

        let line = stderr
            .lines()
            .find(|l| l.contains(ROOT_GROUPS_WARNING_EN))
            .unwrap_or_else(|| panic!("warning missing from stderr:\n{stderr}"));
        assert!(line.ends_with(": docs"), "{line}");
        assert!(stderr.contains("--exclude-groups"), "hint missing");
        assert!(!stdout.contains(ROOT_GROUPS_WARNING_EN));
        for member in ["a", "b"] {
            let sbom = fs::read_to_string(temp.path().join(format!("packages/{member}/sbom.json")))
                .unwrap();
            assert!(!sbom.contains(ROOT_GROUPS_WARNING_EN), "{member}");
        }
    }

    /// The warning is localized with --lang ja
    #[test]
    fn test_workspace_root_groups_warning_ja() {
        let temp = manifest_workspace_with_member_group();

        let (_stdout, stderr) = run_workspace(&temp, &["--lang", "ja"]);

        assert!(stderr.contains(ROOT_GROUPS_WARNING_JA), "{stderr}");
        assert!(!stderr.contains(ROOT_GROUPS_WARNING_EN));
    }

    /// Excluding a member's group only does not silence the root warning
    #[test]
    fn test_workspace_root_groups_warning_survives_member_group_exclusion() {
        let temp = manifest_workspace_with_member_group();

        let (_stdout, stderr) = run_workspace(&temp, &["--exclude-groups", "lint"]);

        assert!(stderr.contains(ROOT_GROUPS_WARNING_EN), "{stderr}");
    }

    /// Excluding every root group, directly or via --production-only, prints no warning,
    /// whatever the spelling of the excluded name (#1015)
    #[test]
    fn test_workspace_no_root_groups_warning_when_all_root_groups_excluded() {
        for flags in [
            &["--exclude-groups", "docs"][..],
            &["--exclude-groups", "Docs"][..],
            &["--production-only"][..],
        ] {
            let temp = manifest_workspace_with_member_group();

            let (_stdout, stderr) = run_workspace(&temp, flags);

            assert!(
                !stderr.contains(ROOT_GROUPS_WARNING_EN),
                "{flags:?}: {stderr}"
            );
        }
    }

    /// A root without [dependency-groups] prints no warning
    #[test]
    fn test_workspace_no_root_groups_warning_without_root_groups() {
        let temp = setup_workspace_temp();

        let (_stdout, stderr) = run_workspace(&temp, &[]);

        assert!(!stderr.contains(ROOT_GROUPS_WARNING_EN), "{stderr}");
    }

    // --- Ignored config `baseline_file` warning (#1353) ---

    const BASELINE_FILE_WARNING_EN: &str =
        "The config key 'baseline_file' is not supported in --workspace mode and is ignored";
    const BASELINE_FILE_WARNING_JA: &str =
        "設定項目 'baseline_file' は --workspace モードではサポートされていないため、無視されます";

    /// A two-member workspace whose config sets `baseline_file`. The file does not
    /// exist on purpose: the path must never be loaded.
    fn workspace_with_config_baseline_file() -> TempDir {
        let temp = setup_workspace_temp();
        fs::write(
            temp.path().join("uv-sbom.config.yml"),
            "baseline_file: missing-baseline.json\n",
        )
        .unwrap();
        temp
    }

    /// The warning is printed once for the run, on stderr only, and every member
    /// SBOM is still written
    #[test]
    fn test_workspace_warns_when_config_baseline_file_is_ignored() {
        let temp = workspace_with_config_baseline_file();

        let (stdout, stderr) = run_workspace(&temp, &[]);

        assert_eq!(
            stderr.matches(BASELINE_FILE_WARNING_EN).count(),
            1,
            "{stderr}"
        );
        assert!(!stdout.contains(BASELINE_FILE_WARNING_EN));
        for member in ["api", "worker"] {
            let sbom = temp.path().join(format!("packages/{member}/sbom.json"));
            assert!(sbom.exists(), "{member}");
        }
    }

    /// The warning is localized with --lang ja
    #[test]
    fn test_workspace_baseline_file_warning_ja() {
        let temp = workspace_with_config_baseline_file();

        let (_stdout, stderr) = run_workspace(&temp, &["--lang", "ja"]);

        assert!(stderr.contains(BASELINE_FILE_WARNING_JA), "{stderr}");
        assert!(!stderr.contains(BASELINE_FILE_WARNING_EN));
    }

    /// Without the config key, nothing mentions `baseline_file`
    #[test]
    fn test_workspace_no_baseline_file_warning_without_config_key() {
        let temp = setup_workspace_temp();

        let (_stdout, stderr) = run_workspace(&temp, &[]);

        assert!(!stderr.contains("baseline_file"), "{stderr}");
    }

    // --- JSON "no effect" startup warning (#1390) ---

    /// --workspace --check-license --format json prints the "no effect" warning
    /// on stderr, the same as single-project mode
    #[test]
    fn test_workspace_check_license_json_prints_no_effect_warning() {
        let temp = setup_workspace_temp();

        let (_exit_code, _stdout, stderr) = run_uv_sbom(&[
            "--workspace",
            "--path",
            temp.path().to_str().unwrap(),
            "--no-check-cve",
            "--check-license",
            "--format",
            "json",
        ]);

        assert!(
            stderr.contains("--check-license has no effect with JSON format"),
            "expected 'no effect' warning on stderr: {stderr}"
        );
    }

    /// --workspace --check-license --format markdown does NOT print the warning
    #[test]
    fn test_workspace_check_license_markdown_no_warning() {
        let temp = setup_workspace_temp();

        let (_exit_code, _stdout, stderr) = run_uv_sbom(&[
            "--workspace",
            "--path",
            temp.path().to_str().unwrap(),
            "--no-check-cve",
            "--check-license",
            "--format",
            "markdown",
        ]);

        assert!(
            !stderr.contains("--check-license has no effect"),
            "warning must not appear for markdown format: {stderr}"
        );
    }

    /// The JSON "no effect" warning is localized with --lang ja
    #[test]
    fn test_workspace_check_license_json_warning_ja() {
        let temp = setup_workspace_temp();

        let (_exit_code, _stdout, stderr) = run_uv_sbom(&[
            "--workspace",
            "--path",
            temp.path().to_str().unwrap(),
            "--no-check-cve",
            "--check-license",
            "--format",
            "json",
            "--lang",
            "ja",
        ]);

        assert!(
            stderr.contains("JSON形式では --check-license は効果がありません"),
            "expected Japanese 'no effect' warning on stderr: {stderr}"
        );
    }
}
