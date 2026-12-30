/// End-to-end tests for `--export-vex` mode (#1412, parent #1247).
///
/// The mode makes no network requests, so these tests run offline.
mod export_vex_tests {
    use assert_cmd::cargo::cargo_bin_cmd;
    use serde_json::Value;
    use std::fs;
    use std::path::Path;
    use tempfile::TempDir;

    const SAMPLE_PROJECT: &str = "tests/fixtures/sample-project";

    /// Copies the sample project's `pyproject.toml` and `uv.lock` into a temp dir.
    fn copy_project() -> TempDir {
        let temp = TempDir::new().expect("failed to create temp dir");
        for file in ["pyproject.toml", "uv.lock"] {
            fs::copy(Path::new(SAMPLE_PROJECT).join(file), temp.path().join(file)).unwrap();
        }
        temp
    }

    /// Runs `uv-sbom --export-vex --path <dir> <extra>` and returns the parsed
    /// stdout JSON and stderr, asserting exit code 0.
    fn export_vex(dir: &Path, extra: &[&str]) -> (Value, String) {
        let output = cargo_bin_cmd!("uv-sbom")
            .arg("--export-vex")
            .arg("--path")
            .arg(dir)
            .args(extra)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");
        let json: Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|e| panic!("stdout is not JSON ({e}); stderr: {stderr}"));
        (json, stderr)
    }

    fn vulnerabilities(json: &Value) -> &Vec<Value> {
        json["vulnerabilities"]
            .as_array()
            .expect("vulnerabilities[]")
    }

    #[test]
    fn test_export_vex_without_suppressions_is_empty_valid_document() {
        let dir = copy_project();
        let (json, stderr) = export_vex(dir.path(), &[]);
        assert_eq!(json["bomFormat"], "CycloneDX");
        assert_eq!(json["specVersion"], "1.7");
        assert!(json["serialNumber"]
            .as_str()
            .unwrap()
            .starts_with("urn:uuid:"));
        assert_eq!(json["metadata"]["tools"][0]["name"], "uv-sbom");
        // Same bom-ref as the SBOM's metadata.component for this project.
        assert_eq!(
            json["metadata"]["component"]["bom-ref"],
            "sample-project-1.0.0"
        );
        assert_eq!(json["metadata"]["component"]["name"], "sample-project");
        assert!(vulnerabilities(&json).is_empty());
        assert!(
            stderr.contains("VEX document contains 0 statement(s)"),
            "{stderr}"
        );
    }

    #[test]
    fn test_export_vex_from_config_ignore_cves() {
        let dir = copy_project();
        fs::write(
            dir.path().join("uv-sbom.config.yml"),
            r#"ignore_cves:
  - id: CVE-2024-0001
    reason: "vulnerable code not reachable from our usage"
  - id: CVE-2024-0002
"#,
        )
        .unwrap();
        let (json, stderr) = export_vex(dir.path(), &[]);
        let vulns = vulnerabilities(&json);
        assert_eq!(vulns.len(), 2, "{json:#}");

        assert_eq!(vulns[0]["id"], "CVE-2024-0001");
        assert_eq!(vulns[0]["analysis"]["state"], "not_affected");
        assert_eq!(vulns[0]["analysis"]["justification"], "code_not_reachable");
        assert_eq!(
            vulns[0]["analysis"]["detail"],
            "vulnerable code not reachable from our usage"
        );
        assert!(vulns[0].get("affects").is_none());

        assert_eq!(vulns[1]["id"], "CVE-2024-0002");
        assert_eq!(vulns[1]["analysis"]["state"], "not_affected");
        assert!(vulns[1]["analysis"].get("justification").is_none());
        assert!(
            stderr.contains("VEX document contains 2 statement(s)"),
            "{stderr}"
        );
    }

    #[test]
    fn test_export_vex_includes_cli_ignore_cve() {
        let dir = copy_project();
        let (json, _) = export_vex(dir.path(), &["--ignore-cve", "GHSA-xxxx-yyyy-zzzz"]);
        let vulns = vulnerabilities(&json);
        assert_eq!(vulns.len(), 1);
        assert_eq!(vulns[0]["id"], "GHSA-xxxx-yyyy-zzzz");
    }

    #[test]
    fn test_export_vex_from_baseline() {
        let dir = copy_project();
        let baseline = dir.path().join("baseline.json");
        fs::write(
            &baseline,
            r#"{
  "version": 1,
  "entries": [
    { "package": "requests", "version": "2.31.0", "id": "CVE-2024-35195" },
    { "package": "urllib3", "version": "2.0.4", "id": "CVE-2023-43804" }
  ]
}"#,
        )
        .unwrap();
        let (json, stderr) = export_vex(dir.path(), &["--baseline", baseline.to_str().unwrap()]);
        let vulns = vulnerabilities(&json);
        assert_eq!(vulns.len(), 2, "{json:#}");
        let refs: Vec<&str> = vulns
            .iter()
            .map(|v| v["affects"][0]["ref"].as_str().unwrap())
            .collect();
        assert!(refs.contains(&"pkg:pypi/requests@2.31.0"), "{refs:?}");
        assert!(refs.contains(&"pkg:pypi/urllib3@2.0.4"), "{refs:?}");
        for v in vulns {
            assert_eq!(v["analysis"]["state"], "not_affected");
        }
        assert!(stderr.contains("Loaded vulnerability baseline"), "{stderr}");
    }

    #[test]
    fn test_export_vex_missing_baseline_warns_and_succeeds() {
        let dir = copy_project();
        let (json, stderr) = export_vex(dir.path(), &["--baseline", "does-not-exist.json"]);
        assert!(vulnerabilities(&json).is_empty());
        assert!(stderr.contains("Baseline file not found"), "{stderr}");
    }

    #[test]
    fn test_export_vex_writes_output_file() {
        let dir = copy_project();
        let out = dir.path().join("vex.json");
        let output = cargo_bin_cmd!("uv-sbom")
            .args(["--export-vex", "--ignore-cve", "CVE-2024-0003", "--path"])
            .arg(dir.path())
            .arg("--output")
            .arg(&out)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0));
        assert!(output.stdout.is_empty());
        let json: Value = serde_json::from_str(&fs::read_to_string(&out).unwrap()).unwrap();
        assert_eq!(vulnerabilities(&json)[0]["id"], "CVE-2024-0003");
    }

    #[test]
    fn test_export_vex_progress_localized_ja() {
        let dir = copy_project();
        let (_, stderr) = export_vex(dir.path(), &["--lang", "ja"]);
        assert!(
            stderr.contains("VEX ドキュメントのステートメント数: 0件"),
            "{stderr}"
        );
    }

    #[test]
    fn test_export_vex_conflicts_with_other_modes() {
        for extra in [
            &["--diff", "HEAD"][..],
            &["--incident", "CVE-2023-32681"][..],
            &["--workspace"][..],
            &["--format", "markdown"][..],
        ] {
            let output = cargo_bin_cmd!("uv-sbom")
                .arg("--export-vex")
                .args(extra)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(2), "{extra:?}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stderr.contains("cannot be used with"),
                "{extra:?}: {stderr}"
            );
        }
    }

    #[test]
    fn test_export_vex_invalid_path_exits_3() {
        let output = cargo_bin_cmd!("uv-sbom")
            .args(["--export-vex", "--path", "/nonexistent/uv-sbom-vex-test"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(3));
    }
}
