# CI Integration

[Back to README](../README.md)

uv-sbom integrates into CI/CD pipelines with structured exit codes, threshold-based vulnerability gating, and ready-to-use workflow examples for GitHub Actions and GitLab CI.

## Table of Contents

- [CI Workflow Examples](#ci-workflow-examples)
- [GitHub Code Scanning (SARIF)](#github-code-scanning-sarif)
- [Exit Codes](#exit-codes)
- [Exit Codes with Vulnerability and License Checking](#exit-codes-with-vulnerability-and-license-checking)
- [Common Error Scenarios](#common-error-scenarios)
- [Usage in Scripts](#usage-in-scripts)
- [Error Handling](#error-handling)
- [Troubleshooting](#troubleshooting)

---

## CI Workflow Examples

Use vulnerability thresholds for CI/CD pipeline integration:

```yaml
# GitHub Actions example
- name: Generate SBOM
  run: uv-sbom --format markdown --output sbom.md

- name: Security Check (High and Critical only)
  run: uv-sbom --format markdown --severity-threshold high

- name: Security Check (CVSS >= 7.0)
  run: uv-sbom --format markdown --cvss-threshold 7.0
```

```yaml
# GitHub Actions - License Compliance Check
- name: License Compliance Check
  run: uv-sbom --check-license --format markdown

- name: Combined Security and License Check
  run: uv-sbom --check-license --severity-threshold high
```

```yaml
# GitHub Actions - Abandoned Package Check
- name: Abandoned Package Detection
  run: uv-sbom --check-abandoned --format markdown
```

```yaml
# GitHub Actions - Yanked Version Check
- name: Yanked Version Detection
  run: uv-sbom --check-yanked --format markdown
```

```yaml
# GitLab CI example
security_scan:
  script:
    - uv-sbom --format markdown --severity-threshold high
  allow_failure: false
```

**Important Notes:**
- Vulnerability results appear in every output format (Markdown, CycloneDX JSON, and SARIF)
- Requires internet connection to query OSV API
- Not available in `--dry-run` mode (skips network operations)
- Use `--exclude` to prevent internal packages from being sent to OSV API

**Example Output:**

When vulnerabilities are found, a section like this is added to the Markdown output:

```markdown
## Vulnerability Report

**⚠️ Security Issues Detected**

The following packages have known security vulnerabilities:

| Package | Current Version | Fixed Version | CVSS | Severity | CVE ID |
|---------|----------------|---------------|------|----------|--------|
| urllib3 | 2.0.0 | 2.0.7 | 9.8 | 🔴 CRITICAL | CVE-2023-45803 |
| requests | 2.28.0 | 2.31.0 | 7.5 | 🟠 HIGH | CVE-2023-32681 |

---

*Vulnerability data provided by [OSV](https://osv.dev) under CC-BY 4.0*
```

> **Note:** Vulnerability IDs (CVE, GHSA, PYSEC, RUSTSEC, etc.) in the vulnerability report are always rendered as hyperlinks, regardless of `--verify-links`. These IDs are sourced from the OSV database and link to authoritative vulnerability databases (NVD, GitHub Advisories, OSV.dev), so link verification is unnecessary.

When no vulnerabilities are found:

```markdown
## Vulnerability Report

**✅ No Known Vulnerabilities**

No security vulnerabilities were found in the scanned packages.

---

*Vulnerability data provided by [OSV](https://osv.dev) under CC-BY 4.0*
```

## GitHub Code Scanning (SARIF)

`--format sarif` writes the findings as a [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) log. Upload it to GitHub Code Scanning to see the findings as alerts in the repository's **Security** tab and in pull requests.

```yaml
# .github/workflows/uv-sbom.yml
name: uv-sbom

on:
  push:
    branches: [main]
  pull_request:

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # required to upload SARIF
    steps:
      - uses: actions/checkout@v7

      - uses: astral-sh/setup-uv@v10.4.2

      - name: Install uv-sbom
        run: uv tool install uv-sbom-bin

      - name: Scan dependencies
        run: uv-sbom --format sarif --output uv-sbom.sarif --check-license --check-yanked --check-abandoned

      - name: Upload to Code Scanning
        if: always()   # upload even when the scan step fails because of findings
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: uv-sbom.sarif
          category: uv-sbom
```

The SARIF log contains the results of every check that is enabled on the command line or in the config file.

### Why the Upload Step Needs `if: always()`

uv-sbom exits with code `1` when it finds vulnerabilities above the threshold, license policy violations, or abandoned or yanked packages, and with code `3` when the details of a vulnerability could not be fetched (see [Exit Codes](#exit-codes)). The SARIF log is still written in both cases. That marks the scan step as failed, and GitHub Actions skips the steps after a failed step. Without `if: always()`, the findings are never uploaded in exactly the runs that have findings.

The job still fails, so a pull request with findings is still blocked. To upload the results without failing the job, add `continue-on-error: true` to the scan step instead.

### Permissions

The upload needs `security-events: write`. Once a workflow sets `permissions`, every permission it does not list is `none`, so `contents: read` is also needed for `actions/checkout`.

- Code Scanning is available for public repositories. Private repositories need GitHub Code Security (GitHub Advanced Security).
- Pull requests from forks get a read-only token, so the upload step fails for them.

### Rule Reference

Each finding becomes one SARIF result. Its `ruleId` and `level` are listed below.

| Rule ID | Level | Tag | Reported by |
|---------|-------|-----|-------------|
| Advisory ID (e.g. `GHSA-6q48-6c7w-9gw2`, `PYSEC-2024-60`, `MAL-...`) | `error`: Critical, High, or malicious package<br>`warning`: Medium, or details could not be fetched<br>`note`: Low or no severity | `security` | CVE check (on by default) |
| `uv-sbom/license-denied` | `error` | `license` | `--check-license` |
| `uv-sbom/license-unknown` | `error` with `license_policy.unknown: deny`<br>`warning` with `license_policy.unknown: warn` | `license` | `--check-license` |
| `uv-sbom/yanked-version` | `error` | `supply-chain` | `--check-yanked` |
| `uv-sbom/abandoned-package` | `note` | `maintenance` | `--check-abandoned` |
| `uv-sbom/python-incompatible` | `warning` | `compatibility` | `--target-python` |
| `uv-sbom/non-pypi-source` | `note` | `supply-chain` | `--check-non-pypi` |
| `uv-sbom/fresh-release` | `warning` | `supply-chain` | `--check-fresh-releases` |

- Vulnerability rules use the advisory ID itself, so each advisory is one rule. The rule's `helpUri` links to the advisory page, and `security-severity` carries the CVSS score when it is known. GitHub uses that score to show Critical, High, Medium, or Low.
- With `--check-exploitability`, vulnerability results also carry `inKev` and `epssPercentile` properties.
- Vulnerabilities below `--severity-threshold` or `--cvss-threshold` are still reported. The thresholds only decide the exit code.
- Vulnerabilities ignored with `--ignore-cve` or a baseline file are not reported.

### Locations and Fingerprints

- Every result points to `uv.lock` as a whole. The results have no line numbers, so an alert opens the file rather than a line in it.
- The location is the bare path `uv.lock`, which GitHub reads relative to the repository root. If the project is in a subdirectory (`--path sub/project`), the alert links to a `uv.lock` at the repository root instead. Issue [#1336](https://github.com/Taketo-Yoda/uv-sbom/issues/1336) tracks this.
- `partialFingerprints` is built from the rule ID, the package name, and the package version. The same finding keeps the same fingerprint across runs, so GitHub updates an existing alert instead of opening a new one, and closes it when the package is upgraded.
- Messages and rule descriptions are always in English, whatever `--lang` is set to, so the alert text does not change between runs.

**Example result** (from `uv-sbom -p examples/sample-project --format sarif`, trimmed):

```json
{
  "ruleId": "GHSA-6q48-6c7w-9gw2",
  "ruleIndex": 0,
  "level": "error",
  "message": {
    "text": "certifi 2024.8.30 is affected by GHSA-6q48-6c7w-9gw2. Fixed in 2026.10.18."
  },
  "locations": [
    {
      "physicalLocation": {
        "artifactLocation": {
          "uri": "uv.lock"
        }
      }
    }
  ],
  "partialFingerprints": {
    "primaryLocationLineHash": "c3191a7a0fe5c77ac6341c139c8b9dd49ae2f6a1cef089c72a6f2bfe4de07055"
  },
  "properties": {
    "tags": [
      "security"
    ],
    "security-severity": "9.1"
  }
}
```

### Unsupported Modes

SARIF output describes one project. `--workspace`, `--diff`, and `--incident` reject `--format sarif` with an error and exit code `2`.

## Exit Codes

uv-sbom returns the following exit codes:

| Exit Code | Description | Examples |
|-----------|-------------|----------|
| 0 | Success | SBOM generated successfully, no vulnerabilities above threshold, `--help` or `--version` displayed |
| 1 | Vulnerabilities or policy violations detected | Vulnerabilities above threshold detected, license policy violations found, abandoned or yanked packages found |
| 2 | Invalid command-line arguments | Unknown option, invalid argument type, malformed `--incident` advisory ID or range |
| 3 | Application error | Missing uv.lock file, invalid project path, invalid exclude pattern, network error, file write error, unknown `--incident` advisory ID, [incomplete vulnerability check](security-checks.md#incomplete-vulnerability-checks) |
| 4 | Affected, no released fix (`--incident` only) | The project is affected by the advisory, but the fix is not yet released on PyPI or no fix exists |

[`--check-fresh-releases`](security-checks.md#fresh-release-detection) is warning-only and never changes the exit code: a run whose only findings are fresh releases exits with `0`.

## Exit Codes with Vulnerability and License Checking

When using CVE or license checking, the exit code behavior changes based on threshold settings:

| Scenario | Exit Code |
|----------|-----------|
| No vulnerabilities found | 0 |
| Vulnerabilities found (no threshold specified) | 1 |
| Vulnerabilities found, all below threshold | 0 |
| Vulnerabilities found, some above threshold | 1 |
| Vulnerability details could not be fetched, and no other check fails | 3 |
| License policy violations detected | 1 |
| Combined: either check fails | 1 |
| Combined: both checks pass | 0 |

**Examples:**
```bash
# Returns 0 if no High/Critical vulnerabilities, even if Low/Medium exist
uv-sbom --format markdown --severity-threshold high

# Returns 0 if no vulnerabilities have CVSS >= 7.0
uv-sbom --format markdown --cvss-threshold 7.0
```

## Common Error Scenarios

**Exit code 3 - Application errors:**
```bash
# Missing uv.lock file
$ uv-sbom --path /path/without/uv-lock
❌ An error occurred:
uv.lock file not found: /path/without/uv-lock/uv.lock
# Exit code: 3

# Invalid exclude pattern (empty)
$ uv-sbom -e ""
❌ An error occurred:
Exclusion pattern cannot be empty
# Exit code: 3

# Invalid exclude pattern (invalid characters)
$ uv-sbom -e "pkg;name"
❌ An error occurred:
Exclusion pattern contains invalid character ';' in pattern 'pkg;name'
# Exit code: 3

# Nonexistent project path
$ uv-sbom --path /nonexistent
❌ An error occurred:
Invalid project path: /nonexistent
# Exit code: 3
```

**Exit code 2 - CLI argument errors:**
```bash
# Unknown option
$ uv-sbom --unknown-option
error: unexpected argument '--unknown-option' found
# Exit code: 2

# Invalid format value
$ uv-sbom --format invalid
error: invalid value 'invalid' for '--format <FORMAT>'
# Exit code: 2
```

## Usage in Scripts

```bash
#!/bin/bash

uv-sbom --format json --output sbom.json

case $? in
  0)
    echo "SBOM generated successfully"
    ;;
  1)
    echo "Vulnerabilities detected above threshold"
    exit 1
    ;;
  2)
    echo "Invalid command-line arguments"
    exit 2
    ;;
  3)
    echo "Application error occurred"
    exit 3
    ;;
esac
```

## Error Handling

uv-sbom provides detailed error messages with helpful suggestions:

- **Missing uv.lock file**: Clear message with suggestions on how to fix
- **Invalid project path**: Validates directory existence before processing
- **License fetch failures**: Retries failed requests (up to 3 attempts) and continues processing
- **File write errors**: Checks directory existence and permissions
- **Progress tracking**: Shows real-time progress during license information retrieval

Example error message:
```
❌ An error occurred:

uv.lock file not found: /path/to/project/uv.lock

💡 Hint: uv.lock file does not exist in project directory "/path/to/project".
   Please run in the root directory of a uv project, or specify the correct path with the --path option.
```

## Troubleshooting

### uv.lock file not found
Ensure you're running the command in a directory containing a `uv.lock` file, or use the `--path` option to specify the correct project directory.

### License information fetch failures
Some packages may fail to retrieve license information from PyPI. The tool will:
1. Automatically retry up to 3 times
2. Continue processing other packages
3. Display warnings for failed packages
4. Include packages in the output without license information if fetching fails

### Network issues
If you're behind a proxy or firewall, ensure that you can access `https://pypi.org`. The tool uses a 10-second timeout for API requests. See [Network Requirements](network.md) for firewall and proxy configuration.
