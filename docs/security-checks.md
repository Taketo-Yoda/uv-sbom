# Security Checks

[Back to README](../README.md)

uv-sbom provides security and supply chain checks that run alongside SBOM generation. This document covers every check, its configuration, and its output format.

## Table of Contents

- [Checking for Vulnerabilities](#checking-for-vulnerabilities)
- [Disabling CVE Checking](#disabling-cve-checking)
- [Vulnerability Threshold Options](#vulnerability-threshold-options)
- [Incomplete Vulnerability Checks](#incomplete-vulnerability-checks)
- [Malicious Packages](#malicious-packages)
- [Vulnerability Baseline](#vulnerability-baseline)
- [License Compliance Check](#license-compliance-check)
- [Abandoned Package Detection](#abandoned-package-detection)
- [Yanked Version Detection](#yanked-version-detection)
- [Fresh Release Detection](#fresh-release-detection)
- [Non-PyPI Source Detection](#non-pypi-source-detection)
- [Python Version Compatibility Check](#python-version-compatibility-check)
- [Exploitability Prioritization (`--check-exploitability`)](#exploitability-prioritization---check-exploitability)
- [Minimum Elements Validation (`--check-minimum-elements`)](#minimum-elements-validation---check-minimum-elements)
- [VEX Export (`--export-vex`)](#vex-export---export-vex)
- [PyPI Link Verification](#pypi-link-verification)
- [Exclude Pattern Input Validation](#exclude-pattern-input-validation)
- [Scanning Untrusted Repositories](#scanning-untrusted-repositories)

---

## Checking for Vulnerabilities

CVE vulnerability checking is **enabled by default** using the [OSV (Open Source Vulnerability) database](https://osv.dev). No flag is required:

```bash
# Check for vulnerabilities in Markdown output (CVE check runs automatically)
uv-sbom --format markdown

# Save vulnerability report to file
uv-sbom --format markdown --output SBOM.md

# Combine with exclude patterns
uv-sbom --format markdown -e "pytest" -e "*-dev"

# Opt out of CVE checking
uv-sbom --format markdown --no-check-cve
```

## Disabling CVE Checking

CVE vulnerability checking is enabled by default. To opt out, use the `--no-check-cve` flag:

```bash
# Generate SBOM without CVE checking
uv-sbom --format markdown --no-check-cve

# Disable via config file
# check_cve: false  (in uv-sbom.config.yml)
```

> **Note:** `--no-check-cve` conflicts with `--severity-threshold`, `--cvss-threshold`, and `--suggest-fix`.

## Vulnerability Threshold Options

You can control which vulnerabilities trigger a non-zero exit code using threshold options:

```bash
# Check for any vulnerabilities (exits with 1 if found)
uv-sbom --format markdown

# Check for High or Critical severity only
uv-sbom --format markdown --severity-threshold high

# Check for Critical severity only
uv-sbom --format markdown --severity-threshold critical

# Check for CVSS >= 7.0 only
uv-sbom --format markdown --cvss-threshold 7.0

# Check for CVSS >= 9.0 (Critical) only
uv-sbom --format markdown --cvss-threshold 9.0
```

**Threshold Options:**
- `--severity-threshold <LEVEL>`: Filter by severity level (low, medium, high, critical)
- `--cvss-threshold <SCORE>`: Filter by CVSS score (0.0-10.0)

**Notes:**
- Only one threshold option can be used at a time
- Cannot be used with `--no-check-cve`
- Vulnerabilities below the threshold are still shown in the report but don't trigger exit code 1
- When using `--cvss-threshold`, vulnerabilities without CVSS scores (N/A) are excluded from threshold evaluation

## Incomplete Vulnerability Checks

OSV first reports which advisories affect your packages, and uv-sbom then fetches the details of each one. If a detail request fails, uv-sbom keeps the finding instead of dropping it. A warning on stderr names each affected advisory, and the report lists it with severity `UNKNOWN` and no CVSS score or fixed version.

Such a finding cannot be compared with a threshold, so it affects the exit code as follows:

- Exit code 1 if the run also has a confirmed issue, such as another vulnerability above the threshold
- Exit code 3 otherwise, the same as when OSV cannot be reached at all

A failed detail request for a [malicious-package advisory](#malicious-packages) (`MAL-`) still gives exit code 1, because the ID alone is enough to fail the run.

With `--workspace`, the same rules apply across all members: a confirmed issue in any member gives exit code 1, and otherwise an unevaluated finding in any member gives exit code 3 (see [uv Workspace Support](workspace.md#aggregate-summary)).

Run uv-sbom again to retry. If the details of one advisory stay unavailable, review it manually and then ignore it with `--ignore-cve` or `ignore_cves` (neither applies to `--diff`). `--update-baseline` does not record findings with severity `UNKNOWN`.

## Malicious Packages

OSV malicious-package advisories (IDs starting with `MAL-`, either as the primary ID or as an alias) always fail the run with exit code 1, regardless of `--severity-threshold` or `--cvss-threshold`. Malware has no CVSS score, so it would otherwise fall below every threshold. These advisories are never written to a [vulnerability baseline](#vulnerability-baseline), and an existing baseline entry for one does not suppress it. To accept one deliberately, ignore it by its exact primary ID with `--ignore-cve` or `ignore_cves`. In the Markdown report, they are listed in a dedicated block at the top of the vulnerability section, with each advisory's summary and an instruction to remove the package, and are not repeated in the regular vulnerability tables. In CycloneDX JSON output, each such advisory's vulnerability entry carries a `uv-sbom:advisory-type` property with value `malicious` (listed first among its properties), so downstream tools can trigger a removal workflow instead of an upgrade; regular vulnerabilities have no `uv-sbom:advisory-type` property.

## Vulnerability Baseline

Use `--baseline` to suppress previously-accepted vulnerability findings. A baseline file records `(package, version, vulnerability_id)` tuples. Only exact matches are suppressed: bumping a package version makes its previously-baselined findings count as new.

```bash
# First run: generate a baseline file from the current findings
uv-sbom --baseline .uv-sbom-baseline.json --update-baseline

# Subsequent runs: suppress known findings; new ones still trigger exit code 1
uv-sbom --baseline .uv-sbom-baseline.json
```

The baseline file is a JSON document with a `version` key and an `entries` array:

```json
{
  "version": 1,
  "entries": [
    {
      "package": "requests",
      "version": "2.25.0",
      "id": "GHSA-9wx4-h78v-vm56"
    }
  ]
}
```

**`--update-baseline`** rewrites the baseline file with all current (unfiltered) findings. Use it when you accept a new batch of known CVEs. Requires `--baseline`. Malicious-package advisories (`MAL-`) are never recorded and never suppressed; see [Malicious Packages](#malicious-packages).

When findings are suppressed, the Markdown vulnerability section includes a footnote:

> _Note: 3 previously-baselined finding(s) suppressed._

**Configuration file:** Set `baseline_file` in `uv-sbom.config.yml` instead of passing `--baseline` on every invocation:

```yaml
baseline_file: .uv-sbom-baseline.json
```

**Mutual exclusion:** `--baseline` cannot be combined with `--no-check-cve` (baselines require vulnerability checking) or `--diff` (diff mode compares two lockfiles and does not apply baselines). When `baseline_file` is set in the config file and `--diff` is used, a warning is printed and the baseline is ignored.

**CI workflow:**
```bash
# Check for new vulnerabilities while suppressing accepted ones
uv-sbom --baseline .uv-sbom-baseline.json --severity-threshold high -f markdown -o report.md

# After review, accept all current findings into the baseline
uv-sbom --baseline .uv-sbom-baseline.json --update-baseline
```

## License Compliance Check

Use the `--check-license` option to check packages against a configurable license policy:

```bash
# Enable license compliance check (using config file policy)
uv-sbom --check-license --format markdown

# With inline policy (overrides config file allow/deny lists; `unknown` still applies)
uv-sbom --check-license --license-allow "MIT,Apache-2.0,BSD-*" --license-deny "GPL-3.0,AGPL-*"

# Combined with vulnerability check
uv-sbom --check-license --severity-threshold high
```

**How it works:**
- **Deny takes precedence over allow**: If a license matches both lists, it is denied
- **Wildcard patterns**: Use `BSD-*`, `AGPL-*` etc. for pattern matching (case-insensitive)
- **Unknown license handling**: Configure how licenses not in either list are treated:
  - `warn` (default): Report as warning but don't fail
  - `deny`: Treat unknown licenses as violations
  - `allow`: Silently allow unknown licenses
- **Exit code**: Returns exit code 1 when policy violations are detected

**Example output:**

```markdown
## License Compliance Check

Policy: 3 allowed patterns, 1 denied pattern | Unknown: warn

### Violations (2 found)

| Package | Version | License | Reason |
|---------|---------|---------|--------|
| some-gpl-lib | 1.0.0 | GPL-3.0 | Denied by policy |
| mystery-pkg | 2.1.0 | Unknown | Not in allow list |
```

## Abandoned Package Detection

Use the `--check-abandoned` option to identify packages that have not received a new release on PyPI within a configurable number of days. This surfaces unmaintained dependencies that may pose a long-term risk even when no CVE has been filed.

```bash
# Enable abandoned package detection (default threshold: 730 days / ~2 years)
uv-sbom --check-abandoned --format markdown

# Use a custom inactivity threshold (e.g., 365 days / 1 year)
uv-sbom --check-abandoned --abandoned-threshold-days 365

# Combined with vulnerability and license checks
uv-sbom --check-abandoned --check-license --severity-threshold high
```

**How it works:**
- Queries the PyPI package-level endpoint (`https://pypi.org/pypi/{name}/json`) for each package
- Compares the latest release date against today minus the configured threshold
- Packages exceeding the threshold appear in the **Abandoned Packages** section of the Markdown output
- If a package's PyPI metadata cannot be fetched, it is skipped without aborting the run
- Requires network access; adds one API call per package

**Output:**
- **Summary table row**: `| Abandoned packages | N | ⚠️ |` when count > 0, `✅` when count == 0
- **Abandoned Packages section**: Table with Package, Version, Last Release date, Days Inactive, and Type (Direct / Transitive)
- When `--check-abandoned` is not passed, the section is omitted entirely and `_Abandoned package check skipped._` is shown below the Summary table

**Config file equivalent:**
```yaml
check_abandoned: true
abandoned_threshold_days: 365  # optional, default: 730
```

**CI Integration example:**
```yaml
# GitHub Actions - Abandoned Package Check
- name: Abandoned Package Detection
  run: uv-sbom --check-abandoned --abandoned-threshold-days 730 --format markdown
```

> **Note:** Abandoned package data appears in Markdown and [SARIF](ci-integration.md#github-code-scanning-sarif) output. CycloneDX JSON output is not affected.

For a demo with guaranteed output, run:

```bash
uv-sbom -p examples/abandoned-packages-project --check-abandoned -f markdown
```

See [`examples/abandoned-packages-project/README.md`](../examples/abandoned-packages-project/README.md) for a full walkthrough.

## Yanked Version Detection

Use the `--check-yanked` option to identify packages whose locked versions have been **yanked on PyPI**. Yanked releases typically indicate critical bugs, security issues, or accidental publishes. Keeping a yanked version in your lock file means you are running a release the maintainer has explicitly retracted.

```bash
# Enable yanked version detection
uv-sbom --check-yanked --format markdown

# Combined with vulnerability and license checks
uv-sbom --check-yanked --check-license --severity-threshold high
```

**How it works:**
- Queries the PyPI per-version endpoint (`https://pypi.org/pypi/{name}/{version}/json`) for each locked package
- Checks whether the version's metadata indicates it has been yanked (`info.yanked`)
- Yanked packages appear in the **Yanked Packages** section of the Markdown output, with the maintainer-supplied reason (if any)
- If a package's PyPI metadata cannot be fetched, it is skipped without aborting the run
- Requires network access; adds one API call per package

**Output:**
- **Summary table row**: `| Yanked packages | N | ⚠️ |` when count > 0, `✅` when count == 0
- **Yanked Packages section**: Table with Package, Version, Type (Direct / Transitive), Reason, and Status
- When `--check-yanked` is not passed, the section is omitted entirely and `_Yanked package check skipped._` is shown below the Summary table

**Config file equivalent:**
```yaml
check_yanked: true
```

**CI Integration example:**
```yaml
# GitHub Actions - Yanked Version Check
- name: Yanked Version Detection
  run: uv-sbom --check-yanked --format markdown
```

> **Note:** Yanked version data appears in Markdown and [SARIF](ci-integration.md#github-code-scanning-sarif) output. CycloneDX JSON output is not affected.

For a demo with guaranteed output, run:

```bash
uv-sbom -p examples/yanked-versions-project --check-yanked --no-check-cve -f markdown
```

**Example output (Yanked Packages section):**

```markdown
## Yanked Packages

Packages whose locked versions have been yanked from PyPI. Yanked releases typically indicate critical bugs, security issues, or accidental publishes. Update to a non-yanked version.

| Package | Version | Type | Reason | Status |
|---------|---------|------|--------|--------|
| requests | 2.32.0 | Direct dependencies | Yanked due to conflicts with CVE-2024-35195 mitigation | ⚠️ |
```

The process exits with code **1** because a yanked package was detected.

See [`examples/yanked-versions-project/README.md`](../examples/yanked-versions-project/README.md) for a full walkthrough.

## Fresh Release Detection

Use the `--check-fresh-releases` option to flag locked package versions that were published to PyPI very recently. Supply-chain attacks such as a compromised maintainer account or a malicious release are often discovered and pulled within days of publication. A cooldown window gives the community time to review a release before it reaches your production environment.

```bash
# Enable fresh release detection (default window: 7 days)
uv-sbom --check-fresh-releases --format markdown

# Use a shorter cooldown window (e.g., 3 days)
uv-sbom --check-fresh-releases --fresh-release-days 3

# Combined with other supply-chain checks
uv-sbom --check-fresh-releases --check-yanked --check-abandoned
```

`--fresh-release-days` requires `--check-fresh-releases`. `--check-fresh-releases` cannot be combined with `--incident`.

**How it works:**
- Queries the PyPI per-version endpoint (`https://pypi.org/pypi/{name}/{version}/json`) for each locked PyPI package and reads the upload time of that exact version
- A version is reported when it was uploaded less than `--fresh-release-days` days ago. A version exactly N days old is not reported, and `0` reports nothing
- Packages from non-PyPI sources (private registries, Git, local paths, direct URLs) are skipped
- If a package's PyPI metadata cannot be fetched, it is skipped without aborting the run
- Requires network access; adds one API call per PyPI package. Data fetched by `--check-abandoned` is not reused, because that check reads the latest release, not the locked version

**Output:**
- **Summary table row**: `| Fresh releases | N | ⚠️ |`, shown only when at least one fresh release is found. When nothing is found, neither the row nor the section appears
- **Fresh Releases section**: Table with Package, Version, Type (direct or transitive dependency), Upload Date (UTC), and Days Since Release, followed by a short note on why recent releases deserve review
- With `--workspace`, each member's SBOM lists its own fresh releases, and the aggregate summary names the affected members (`Members with fresh releases: ...`)

**Warning-only:** fresh releases never change the exit code. A run whose only findings are fresh releases exits with code **0**.

**Config file equivalent:**
```yaml
check_fresh_releases: true
fresh_release_days: 3  # optional, default: 7
```

> **Note:** Fresh release data appears only in Markdown output. CycloneDX JSON and SARIF output are not affected.

Because the result depends on the current date, no example project produces output with the default 7-day window permanently. To see the section with real data, widen the window:

```bash
uv-sbom -p examples/yanked-versions-project --check-fresh-releases --fresh-release-days 60 --no-check-cve -f markdown
```

**Example output** (run on 2026-12-31; your dates and results will differ):

```markdown
| Fresh releases | 2 | ⚠️ |
```

```markdown
## ⚠️ Fresh Releases

2 locked package version(s) were published to PyPI within the last 60 day(s).

| Package | Version | Type | Upload Date (UTC) | Days Since Release |
|---------|---------|------|-------------------|--------------------|
| charset-normalizer | 3.5.3 | Transitive dependencies | 2026-11-23 | 37 |
| certifi | 2026.11.20 | Transitive dependencies | 2026-11-20 | 39 |

> Newly published versions have had little time for community review, and supply-chain attacks such as compromised maintainer accounts are often discovered within days of a release. Consider waiting until these versions pass the threshold, or review their changes before deploying to production.
```

## Non-PyPI Source Detection

Use the `--check-non-pypi` option to identify packages installed from sources other than the official PyPI registry (git repositories, direct URLs, private registries). This helps detect potential supply chain risks unique to uv projects, since uv.lock explicitly records the source type for every package.

```bash
# Enable non-PyPI source detection
uv-sbom --check-non-pypi --format markdown
```

**How it works:**
- Reads the source classification directly from `uv.lock` (no network access, no PyPI API calls)
- Flags packages sourced from a **Private Registry**, **Git** repository, or **Direct URL**
- Local filesystem paths (`path = "..."`) and workspace members are not flagged. These are expected in uv workspace layouts and are not considered external supply chain risk

**Output:**
- **Non-PyPI Package Sources section**: Appears in the Markdown output listing the total count (direct vs. transitive) followed by a table of Package, Version, Source Type, and Source
- When `--check-non-pypi` is not passed, or no packages match, the section is omitted entirely

**Example output:**
```markdown
## ⚠️ Non-PyPI Package Sources

3 packages are sourced from outside the official PyPI registry (1 direct, 2 transitive).

| Package | Version | Source Type | Source |
|---------|---------|-------------|--------|
| acme-analytics-sdk | 1.4.0 | Private Registry | https://pypi.acme-corp.example/simple |
| edge-config | 2.1.0 | Direct URL | https://downloads.acme-corp.example/edge-config-2.1.0-py3-none-any.whl |
| telemetry-agent | 0.9.2 | Git | https://github.com/acme-corp/telemetry-agent?rev=9f2c1ab |

> Packages from non-PyPI sources may not be subject to PyPI's security policies. Review each package's origin before production deployment.
```

**Config file equivalent:**
```yaml
check_non_pypi: true
```

> **Note:** Non-PyPI source detection requires no network access: all data is read directly from `uv.lock`.

For a demo with guaranteed output, run:

```bash
uv-sbom -p examples/non-pypi-sources-project --check-non-pypi --no-check-cve -f markdown
```

See [`examples/non-pypi-sources-project/README.md`](../examples/non-pypi-sources-project/README.md) for a full walkthrough.

## Python Version Compatibility Check

Use the `--target-python` option to check whether any dependency declares a `Requires-Python` constraint (via PyPI metadata) that is incompatible with a target Python version. This helps detect dependencies that would break if you upgraded (or downgraded) your project's Python version.

```bash
# Check compatibility with Python 3.8
uv-sbom --target-python 3.8 --format markdown

# Combine with other checks
uv-sbom --target-python 3.8 --check-license --severity-threshold high
```

**How it works:**
- Queries the PyPI version-level endpoint (`https://pypi.org/pypi/{name}/{version}/json`) for each locked package version
- Compares the package's declared `Requires-Python` constraint (PEP 440) against the target version
- Packages with no declared constraint, or an unparseable constraint, are treated as compatible
- If a package's PyPI metadata cannot be fetched, it is skipped without aborting the run
- Requires network access; adds one API call per package

**Output:**
- **Python Compatibility Issues section**: Appears in the Markdown output when any incompatible package is found, listing the total count (direct vs. transitive) followed by a table of Package, Version, Requires-Python, and Type
- **Python Compatibility section (all clear)**: Appears instead when every package is compatible with the target version
- When `--target-python` is not passed, no compatibility section is rendered

**Example output:**
```markdown
## ⚠️ Python 3.8 Compatibility Issues

11 package(s) incompatible with the target Python version (0 direct, 11 transitive).

| Package | Version | Requires-Python | Type |
|---------|---------|-----------------|------|
| coverage | 7.14.3 | >=3.10 | Transitive dependencies |
| iniconfig | 2.3.0 | >=3.10 | Transitive dependencies |
| librt | 0.11.0 | >=3.9 | Transitive dependencies |
| markupsafe | 3.0.3 | >=3.9 | Transitive dependencies |
| mypy | 2.1.0 | >=3.10 | Transitive dependencies |
| pathspec | 1.1.1 | >=3.9 | Transitive dependencies |
| pluggy | 1.6.0 | >=3.9 | Transitive dependencies |
| pygments | 2.20.0 | >=3.9 | Transitive dependencies |
| pytest | 9.1.1 | >=3.10 | Transitive dependencies |
| pytest-cov | 7.1.0 | >=3.9 | Transitive dependencies |
| typing-extensions | 4.15.0 | >=3.9 | Transitive dependencies |
```

Produced by running against [`examples/sample-project`](../examples/sample-project):

```bash
uv-sbom -p examples/sample-project --target-python 3.8 --no-check-cve -f markdown
```

**Config file equivalent:**
```yaml
target_python: "3.8"
```

## Exploitability Prioritization (`--check-exploitability`)

Use the `--check-exploitability` option to enrich CVE results with real-world exploitation data from two authoritative sources:

- **EPSS** (Exploit Prediction Scoring System) from [FIRST.org](https://www.first.org/epss/): a percentile ranking indicating the likelihood that a CVE will be exploited in the wild within the next 30 days
- **CISA KEV** (Known Exploited Vulnerabilities) catalog from [CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog): a curated list of CVEs with confirmed active exploitation

```bash
# Enrich vulnerability results with EPSS and KEV data
uv-sbom --check-exploitability --format markdown

# Combine with other checks
uv-sbom --check-exploitability --severity-threshold high --check-license
```

**How it works:**
- Fetches EPSS scores and percentiles from the FIRST.org EPSS API (`https://api.first.org/data/v1/epss`)
- Downloads the CISA KEV JSON feed to check whether each CVE has confirmed active exploitation
- Results are displayed as two additional columns in the vulnerability table and resolution guide
- If exploitability data is not available for any CVE, the columns are omitted entirely

**Output:**
- **Exploited (KEV) column**: Shows "Yes" for CVEs in the CISA KEV catalog, "No" otherwise
- **EPSS column**: Shows the EPSS percentile as an ordinal string (e.g., "97th percentile")
- These columns appear only when at least one CVE has exploitability data

**Example output:**

Produced by running against [`examples/suggest-fix-project`](../examples/suggest-fix-project):

```bash
uv-sbom -p examples/suggest-fix-project --check-exploitability -f markdown
```

```markdown
## Vulnerability Report

| Package | Current Version | Fixed Version | CVSS | Severity | Vulnerability ID | Exploited (KEV) | EPSS |
|---------|-----------------|---------------|------|----------|------------------|-----------------|------|
| urllib3 | 2.0.4 | 2.6.3 | 7.5 | 🟠 HIGH | GHSA-38jv-5279-wg99 | No | 87th percentile |
| certifi | 2023.7.22 | 2024.7.4 | N/A | 🟢 LOW | GHSA-248v-346w-9cwc | No | 63rd percentile |
| h11 | 0.14.0 | 0.16.0 | 9.1 | 🔴 CRITICAL | GHSA-vqfr-h8mv-ghfj | No | 46th percentile |
| urllib3 | 2.0.4 | 2.0.7 | 4.2 | 🟡 MEDIUM | GHSA-g4mx-q9vg-27p4 | No | 43rd percentile |
| anyio | 4.0.0 | 4.14.2 | N/A | 🔴 CRITICAL | GHSA-82r6-8w77-94w6 | No | 19th percentile |
```

_(32 vulnerabilities total; excerpt sorted by EPSS percentile. EPSS values are live data and may change over time.)_

**Config file equivalent:**
```yaml
check_exploitability: true
```

> **Note:** `--check-exploitability` requires CVE checking to be enabled and conflicts with `--no-check-cve`. It adds two network requests (FIRST.org EPSS API and CISA KEV catalog feed) per SBOM generation.

## Minimum Elements Validation (`--check-minimum-elements`)

Use `--check-minimum-elements <PROFILE>` to validate whether the SBOM data uv-sbom collected contains the fields that a regulatory profile requires. The check compares the data written to the CycloneDX JSON output (`--format json`) against a built-in checklist for the selected profile.

This check is **informational only** — it does not change the exit code.

```bash
# Validate against the CISA 2026 minimum elements profile
uv-sbom -p . --check-minimum-elements cisa2026 -f markdown

# Validate against the BSI TR-03183-2 profile
uv-sbom -p . --check-minimum-elements bsi -f markdown

# Validate against the EU Cyber Resilience Act profile
uv-sbom -p . --check-minimum-elements cra -f markdown
```

### Available Profiles

| Profile | Standard | Fields Checked |
|---------|----------|----------------|
| `cisa2026` | CISA Minimum Elements (2026) | 7 |
| `bsi` | BSI TR-03183-2 | 9 |
| `cra` | EU Cyber Resilience Act | 8 |

### Output

Each field is reported as one of:

- **✓** (present) — the field is present for all components
- **◐** (partial) — the field is present for some but not all components
- **✗** (missing) — the field is missing entirely

**Example — CISA 2026** (run against [`examples/sample-project`](../examples/sample-project)):

```bash
uv-sbom -p examples/sample-project --check-minimum-elements cisa2026 -f markdown
```

```markdown
## Minimum Elements Check (CISA 2026)

7 fields checked: 0 partial, 2 missing.

- ✗ **Supplier Name**: supplier of each component; uv-sbom does not collect supplier information, so this is always reported as missing
- ✓ **Component Name**: name of each component
- ✓ **Component Version**: version of each component
- ✓ **Unique Identifier**: Package URL (PURL) of each component
- ✓ **Dependency Relationship**: dependency graph between components
- ✗ **Author of SBOM Data**: person or organization that authored the SBOM data; uv-sbom records only the generating tool, so this is always reported as missing
- ✓ **Timestamp**: time the SBOM was generated
```

**Example — BSI TR-03183-2** (additional fields beyond CISA 2026):

```bash
uv-sbom -p examples/sample-project --check-minimum-elements bsi -f markdown
```

```markdown
## Minimum Elements Check (BSI TR-03183-2)

9 fields checked: 2 partial, 2 missing.

- ✗ **Supplier Name**: supplier of each component; uv-sbom does not collect supplier information, so this is always reported as missing
- ✓ **Component Name**: name of each component
- ✓ **Component Version**: version of each component
- ✓ **Unique Identifier**: Package URL (PURL) of each component
- ✓ **Dependency Relationship**: dependency graph between components
- ✗ **Author of SBOM Data**: person or organization that authored the SBOM data; uv-sbom records only the generating tool, so this is always reported as missing
- ✓ **Timestamp**: time the SBOM was generated
- ◐ **Component Hash** (partial: not all components): SHA-256 hash of each component
- ◐ **License Information** (partial: not all components): license of each component
```

**Example — EU CRA** (run against [`examples/sample-project`](../examples/sample-project)):

```bash
uv-sbom -p examples/sample-project --check-minimum-elements cra -f markdown
```

```markdown
## Minimum Elements Check (EU CRA)

8 fields checked: 1 partial, 2 missing.

- ✗ **Supplier Name**: supplier of each component; uv-sbom does not collect supplier information, so this is always reported as missing
- ✓ **Component Name**: name of each component
- ✓ **Component Version**: version of each component
- ✓ **Unique Identifier**: Package URL (PURL) of each component
- ✓ **Dependency Relationship**: dependency graph between components
- ✗ **Author of SBOM Data**: person or organization that authored the SBOM data; uv-sbom records only the generating tool, so this is always reported as missing
- ✓ **Timestamp**: time the SBOM was generated
- ◐ **Component Hash** (partial: not all components): SHA-256 hash of each component
```

### Localization

When `--lang ja` is set, the section heading and field labels are rendered in Japanese:

```bash
uv-sbom -p . --check-minimum-elements cisa2026 -f markdown --lang ja
```

**Config file equivalent:**
```yaml
check_minimum_elements: cisa2026
```

> **Note:** The validation checks the data that uv-sbom writes to the CycloneDX JSON output. The Markdown report does not display every checked field (e.g., dependency relationships are in the JSON `dependencies` array, not the Markdown table). A ◐ (partial) status means some components lack the field — this is common for Component Hash and License Information, where PyPI metadata may be incomplete for certain packages.

## VEX Export (`--export-vex`)

`--export-vex` exports a [CycloneDX VEX](https://cyclonedx.org/capabilities/vex/) (Vulnerability Exploitability eXchange) document built from your project's vulnerability suppressions — the config file's `ignore_cves`, `--ignore-cve` flags, and the `--baseline` file — instead of an SBOM. The mode performs no dependency scan and makes no network requests.

```bash
# Export VEX from config-file suppressions
uv-sbom --export-vex -p examples/sample-project -c examples/sample-project/config/uv-sbom.config.yml

# Export VEX with CLI-level suppressions
uv-sbom --export-vex --ignore-cve GHSA-xxxx-yyyy-zzzz

# Combine config suppressions and baseline
uv-sbom --export-vex --baseline .uv-sbom-baseline.json

# Write to file instead of stdout
uv-sbom --export-vex --output vex.json
```

### How it works

1. Reads `ignore_cves` entries (with optional `reason` fields) from the config file
2. Reads `--ignore-cve` IDs from the command line
3. Reads suppressed CVE IDs from the `--baseline` file (if provided)
4. Maps each suppression's `reason` text to a CycloneDX VEX analysis state and justification (see the mapping table below)
5. Writes CycloneDX 1.7 VEX JSON to stdout or `--output`

The VEX document's `metadata.component` matches the SBOM generated for the same project, so external tools can correlate the two documents. A missing baseline file produces a warning, not an error. The command always exits 0 on success: a VEX export reports assessments, not findings.

### Justification mapping

uv-sbom maps the free-text `reason` of each suppression to a CycloneDX VEX analysis state and justification category. Matching is case-insensitive, and `_` / `-` are treated as spaces (so `code_not_present` and `code-not-present` both match). The first matching rule wins.

| Reason keyword | VEX analysis state | VEX justification |
|----------------|-------------------|-------------------|
| (none or blank) | `not_affected` | — |
| "false positive" | `false_positive` | — |
| "code not present", "not present", "not installed", "not included" | `not_affected` | `code_not_present` |
| "not reachable", "unreachable", "never called", "not called", "not invoked" | `not_affected` | `code_not_reachable` |
| "requires configuration", "non default configuration", "not configured" | `not_affected` | `requires_configuration` |
| "requires dependency" | `not_affected` | `requires_dependency` |
| "requires environment" | `not_affected` | `requires_environment` |
| "protected by compiler" | `not_affected` | `protected_by_compiler` |
| "protected at runtime", "runtime protection" | `not_affected` | `protected_at_runtime` |
| "firewall", "WAF", "perimeter", "web application firewall" | `not_affected` | `protected_at_perimeter` |
| "mitigated by", "mitigation", "compensating control", "mitigating control" | `not_affected` | `protected_by_mitigating_control` |
| (any other non-empty text) | `not_affected` | — (detail preserved) |

The original reason text is always preserved in the `analysis.detail` field, so a reader can check the category against the team's rationale.

### Example config

```yaml
ignore_cves:
  - id: GHSA-8vj2-vxx3-667w
    reason: "Pillow buffer overflow - accepted risk for demo project"
  - id: GHSA-2xpw-w6gg-jr37
    reason: "urllib3 SSRF via redirect - mitigated by network policy"
```

### Example output

The following output was generated from the sample project:

```bash
uv-sbom --export-vex -p examples/sample-project -c examples/sample-project/config/uv-sbom.config.yml
```

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.7",
  "version": 1,
  "serialNumber": "urn:uuid:...",
  "metadata": {
    "timestamp": "2026-12-30T00:24:56+00:00",
    "tools": [
      {
        "name": "uv-sbom",
        "version": "4.4.0"
      }
    ],
    "component": {
      "type": "application",
      "name": "sample-project",
      "bom-ref": "sample-project-0.1.0"
    }
  },
  "vulnerabilities": [
    {
      "id": "GHSA-8vj2-vxx3-667w",
      "analysis": {
        "state": "not_affected",
        "detail": "Pillow buffer overflow - accepted risk for demo project"
      }
    },
    {
      "id": "GHSA-2xpw-w6gg-jr37",
      "analysis": {
        "state": "not_affected",
        "justification": "protected_by_mitigating_control",
        "detail": "urllib3 SSRF via redirect - mitigated by network policy"
      }
    },
    {
      "id": "GHSA-q2x7-8rv6-6q7h",
      "analysis": {
        "state": "not_affected",
        "detail": "Jinja2 XSS in xmlattr - xmlattr filter not used in templates"
      }
    },
    {
      "id": "GHSA-2g68-c3qc-8985",
      "analysis": {
        "state": "not_affected",
        "detail": "Werkzeug debugger RCE - debugger disabled in production"
      }
    },
    {
      "id": "GHSA-9wx4-h78v-vm56",
      "analysis": {
        "state": "not_affected",
        "detail": "Requests proxy auth leak - no proxy used in this project"
      }
    },
    {
      "id": "GHSA-jjg7-2v4v-x38h",
      "analysis": {
        "state": "not_affected",
        "detail": "IDNA DoS - input length validated at application layer"
      }
    }
  ]
}
```

The second entry (`GHSA-2xpw-w6gg-jr37`) shows the justification mapping in action: the reason text "mitigated by network policy" matched the `protected_by_mitigating_control` justification.

### Compatible flags

`--export-vex` is compatible with `--path`, `--output`, `--config`, `--no-config`, `--ignore-cve`, `--baseline`, and `--lang`. It conflicts with all SBOM scan and check flags (`--format`, `--diff`, `--incident`, `--workspace`, `--check-license`, etc.).

> **Note:** `--export-vex` has no config-file equivalent. A config key would turn every run into a VEX export, suppressing the SBOM that most users expect.

## PyPI Link Verification

Use the `--verify-links` option to validate that packages exist on PyPI before generating hyperlinks. Packages that don't exist on PyPI will be rendered as plain text:

```bash
# Generate Markdown with verified PyPI links
uv-sbom --format markdown --verify-links

# Combine with other options
uv-sbom --format markdown --verify-links --output SBOM.md
```

**Behavior:**
- Without `--verify-links`: All package names get PyPI hyperlinks (default, fast)
- With `--verify-links`: Only verified packages get hyperlinks; unverified packages render as plain text
- Network errors gracefully fall back to plain text (no crash)
- Requests are executed in parallel (max 10 concurrent) for performance

## Exclude Pattern Input Validation

The `-e`/`--exclude` option implements the following security measures to protect against malicious input:

### Character Restrictions

Only the following characters are allowed in patterns:
- **Alphanumeric characters**: a-z, A-Z, 0-9, Unicode letters/numbers
- **Hyphens** (`-`), **underscores** (`_`), **dots** (`.`): Common in package names
- **Square brackets** (`[`, `]`): For package extras (e.g., `requests[security]`)
- **Asterisks** (`*`): For wildcard matching

Control characters, shell metacharacters, and path separators are blocked to prevent:
- Terminal escape sequence injection
- Log injection attacks
- Command injection (defense in depth)

### Pattern Limits

- **Maximum patterns**: 64 patterns can be specified per invocation
- **Maximum length**: 255 characters per pattern
- **Minimum content**: Patterns must contain at least one non-wildcard character

These limits prevent denial-of-service attacks via:
- Excessive memory consumption
- CPU exhaustion from complex pattern matching

### Examples

**Valid patterns**:
```bash
uv-sbom -e 'pytest'           # Exact match
uv-sbom -e 'test-*'           # Prefix wildcard
uv-sbom -e '*-dev'            # Suffix wildcard
uv-sbom -e 'package[extra]'   # Package with extras
```

**Invalid patterns** (rejected with error):
```bash
uv-sbom -e ''                 # Empty pattern
uv-sbom -e '***'              # Only wildcards
uv-sbom -e 'pkg;rm -rf /'     # Contains shell metacharacter
uv-sbom -e "$(cat /etc/passwd)" # Shell command substitution blocked
```

---

## Scanning Untrusted Repositories

When scanning repositories you do not fully trust (third-party code, open-source
forks, pull requests from external contributors), always pass `--no-config`:

```bash
uv-sbom --no-config --check-cve /path/to/untrusted-repo
```

uv-sbom auto-discovers `uv-sbom.config.yml` from the project directory. A malicious
repository could include a config file that:

- Disables CVE checking (`check_cve: false`)
- Raises severity thresholds to suppress findings (`cvss_threshold: 10.0`)
- Ignores known vulnerabilities (`ignore_cves`)

`--no-config` disables config discovery so only CLI flags you explicitly pass take
effect.

For CI pipelines that scan third-party repositories, include `--no-config` in the
command line. See also [SECURITY.md](../SECURITY.md#scanning-untrusted-repositories).

For more detailed security information, including threat model and attack vectors, see [SECURITY.md](../SECURITY.md).
