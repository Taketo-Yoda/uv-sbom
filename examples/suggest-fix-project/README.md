# suggest-fix-project

An example project designed to demonstrate the `--suggest-fix` flag of `uv-sbom`.

## Purpose

This project contains **intentionally outdated direct dependencies** whose locked versions
introduce **vulnerable transitive packages**. It is designed so that:

- Upgrading one direct dependency (`httpx`) **can** resolve the transitive vulnerability
  → the `--suggest-fix` output shows an **Upgradable** recommendation.
- Upgrading another direct dependency (`requests`) **cannot** fully resolve the transitive
  vulnerability in a single upgrade step → the output shows an **Unresolvable** warning.

Both outcomes are real results produced by running `uv lock --upgrade-package` under the hood.

> ⚠️ **Do not use these package versions in production.** They are intentionally vulnerable
> for demonstration purposes only.

## Dependency Setup

| Direct Dependency | Locked Version | Transitive Dep | Transitive Version | CVE |
|-------------------|---------------|----------------|--------------------|-----|
| `httpx` | 0.24.1 | `h11` (via `httpcore`) | 0.14.0 | [GHSA-vqfr-h8mv-ghfj](https://github.com/advisories/GHSA-vqfr-h8mv-ghfj) CRITICAL |
| `requests` | 2.31.0 | `urllib3` | 2.0.4 | Multiple HIGH/MEDIUM CVEs |

### Why upgrading `httpx` fixes `h11` (Upgradable)

```
httpx 0.24.1  →  httpcore <0.18.0  →  h11 0.14.x   (CRITICAL CVE)
httpx (latest) →  httpcore ==1.*    →  h11 >=0.16.0  (FIXED)
```

When `uv lock --upgrade-package httpx` is run, httpx upgrades to its latest version,
which requires `httpcore==1.*`. The latest `httpcore` in turn requires `h11>=0.16`,
so uv resolves h11 to a fixed version.

### Why upgrading `requests` does NOT fix `urllib3` (Unresolvable)

```
requests 2.31.0  →  urllib3 >=1.21.1,<1.27  (locked: 2.0.4*)
requests (latest) →  urllib3 >=1.21.1,<3     (still allows 2.0.4)
```

When `uv lock --upgrade-package requests` is run, requests upgrades to its latest version, but its
constraint on urllib3 is looser (`<3`), so uv keeps urllib3 at 2.0.4. The urllib3 2.x
CVEs require upgrading urllib3 directly — something outside the scope of what upgrading
`requests` alone can achieve.

> *Note: The lock resolved to urllib3 2.0.4 because it was the latest version available
> at the time the lock was created (2023-09-01 cut-off).

## Prerequisites

- `uv-sbom` built from source (`cargo build --release`) or installed
- `uv` CLI available in PATH (required for `--suggest-fix`)

## Usage

### Step 1: Basic CVE check (no upgrade suggestions)

```bash
# From the repository root
uv-sbom -p examples/suggest-fix-project -f markdown
```

**What you will see:**
- Vulnerability Report table listing CVEs across all vulnerable packages in the lockfile
- Vulnerability Resolution Guide showing which direct dep introduces each transitive CVE
- **No "Recommended Action" column** (--suggest-fix not used)

### Step 2: With Upgrade Advisor (`--suggest-fix`)

```bash
uv-sbom -p examples/suggest-fix-project --suggest-fix -f markdown
```

**Output excerpt (Vulnerability Resolution Guide):**

```markdown
## Vulnerability Resolution Guide

The following transitive dependencies have known vulnerabilities. The table shows which direct dependency introduces each vulnerable package.

| Vulnerable Package | Current | Fixed Version | Severity | Introduced By (Direct Dep) | Recommended Action | Vulnerability ID |
|--------------------|---------|---------------|----------|----------------------------|--------------------|------------------|
| h11 | 0.14.0 | 0.16.0 | 🔴 CRITICAL | httpx (0.24.1) | ⬆️ Upgrade httpx → 0.29.0 (resolves h11 to 0.16.0) | [GHSA-vqfr-h8mv-ghfj](https://github.com/advisories/GHSA-vqfr-h8mv-ghfj) |
| idna | 3.4 | 3.7 | 🟡 MEDIUM | httpx (0.24.1), requests (2.31.0) | ⚠️ Cannot resolve: upgrading httpx still resolves idna to 3.4 which does not satisfy >= 3.7 💡 Workaround: add `"idna>=3.7"` to `[tool.uv].constraint-dependencies` (✅ verified: resolves to 3.21) | [GHSA-jjg7-2v4v-x38h](https://github.com/advisories/GHSA-jjg7-2v4v-x38h) |
| urllib3 | 2.0.4 | 2.6.0 | 🟠 HIGH | requests (2.31.0) | ⚠️ Cannot resolve: upgrading requests still resolves urllib3 to 2.0.4 which does not satisfy >= 2.6.0 💡 Workaround: add `"urllib3>=2.6.0"` to `[tool.uv].constraint-dependencies` (✅ verified: resolves to 2.8.0) | [GHSA-2xpw-w6gg-jr37](https://github.com/advisories/GHSA-2xpw-w6gg-jr37) |
```

_(3 of 34 rows from one run; resolved versions may change as new package versions are published.)_

For "Unresolvable" cases, `--suggest-fix` now additionally suggests adding the package to
[`[tool.uv].constraint-dependencies`](https://docs.astral.sh/uv/concepts/dependencies/#constraint-dependencies)
and verifies whether the constraint resolves the vulnerability. See
[docs/dependency-insight.md](../../docs/dependency-insight.md#constraint-dependencies-workaround) for details.

### Step 3: CycloneDX output with upgrade properties

```bash
uv-sbom -p examples/suggest-fix-project --suggest-fix -f cyclonedx
```

**What you will see:**
- Vulnerability entries with additional `properties`:
  - `uv-sbom:recommended-action`: human-readable recommendation
  - `uv-sbom:resolved-version`: the transitive dep version after simulated upgrade

### Step 4: With Exploitability Prioritization (`--check-exploitability`)

```bash
uv-sbom -p examples/suggest-fix-project --check-exploitability -f markdown
```

**What you will see:**
- "Exploited (KEV)" and "EPSS" columns added to the Vulnerability Report table and Resolution Guide
- CVEs in the CISA KEV catalog show "Yes" in the Exploited column
- EPSS percentile shown as an ordinal string (e.g., "87th percentile")
- Vulnerabilities sorted by EPSS percentile (highest first), helping you prioritize which CVEs to fix

**Output excerpt (Vulnerability Resolution Guide):**

```markdown
| Vulnerable Package | Current | Fixed Version | Severity | Introduced By (Direct Dep) | Vulnerability ID | Exploited (KEV) | EPSS |
|--------------------|---------|---------------|----------|----------------------------|------------------|-----------------|------|
| urllib3 | 2.0.4 | 2.6.3 | 🟠 HIGH | requests (2.31.0) | GHSA-38jv-5279-wg99 | No | 87th percentile |
| certifi | 2023.7.22 | 2024.7.4 | 🟢 LOW | httpx (0.24.1), requests (2.31.0) | GHSA-248v-346w-9cwc | No | 63rd percentile |
| h11 | 0.14.0 | 0.16.0 | 🔴 CRITICAL | httpx (0.24.1) | GHSA-vqfr-h8mv-ghfj | No | 46th percentile |
| anyio | 4.0.0 | 4.14.2 | 🔴 CRITICAL | httpx (0.24.1) | GHSA-82r6-8w77-94w6 | No | 19th percentile |
```

_(Excerpt sorted by EPSS percentile. Vulnerability counts and EPSS values are live data and may change over time.)_

### Step 5: Filter by severity

```bash
# Only show HIGH and CRITICAL vulnerabilities
uv-sbom -p examples/suggest-fix-project --suggest-fix \
  --severity-threshold high -f markdown
```

### Step 6: Dependency tree visualization (`--show-dependency-tree`)

This project's `httpx` → `httpcore` → `anyio` → `idna`/`sniffio` chain is 3 levels deep,
which makes it the shipped example that can actually demonstrate the truncation indicator
at a reduced depth — see the [main README](../../README.md)'s "Dependency Tree Visualization"
section for the full, real output of both commands below.

```bash
# Full tree (default depth 3 — no truncation)
uv-sbom -p examples/suggest-fix-project --show-dependency-tree --no-check-cve -f markdown

# Truncated at depth 2 — anyio's children are cut off
uv-sbom -p examples/suggest-fix-project --show-dependency-tree --dependency-tree-depth 2 --no-check-cve -f markdown
```

**What you will see:**
- `## Dependency Tree` section with one root per direct dependency (`httpx`, `requests`)
- At depth 2, `anyio`'s children are replaced with a `... (truncated)` marker and a trailing note naming the applied depth

### Step 7: Incident response (`--incident`)

The locked `urllib3` 2.0.4 is affected by GHSA-v845-jxx5-vc9f (CVE-2023-43804). That advisory has a backported fix
(2.0.6) inside the range `requests` allows, so this project shows the "verified upgrade command" path.
See the [main README](../../README.md)'s "Incident Response" section for the full, real output.

```bash
# Affected, fix released, verified command → exit code 1
uv-sbom -p examples/suggest-fix-project --incident GHSA-v845-jxx5-vc9f

# Not affected (requests is locked at the fixed 2.31.0); the CVE ID is resolved to its GHSA record → exit code 0
uv-sbom -p examples/suggest-fix-project --incident CVE-2023-32681

# Same check with a manually supplied range (for an advisory not yet in OSV; quote it) → exit code 1
uv-sbom -p examples/suggest-fix-project --incident "urllib3<2.0.6"
```

**What you will see:**
- `### 1. Impact` with `urllib3` 2.0.4 as a transitive dependency via `requests → urllib3`
- `### 2. Patch status` with `fixed in 2.0.6 — released`
- `### 3. Next action` with a dry-run-verified `uv lock --upgrade-package urllib3==2.0.6` + `uv sync` block
- With the manual range, the heading is `` ## Incident Report (manual range): `urllib3<2.0.6` `` followed by a notice that the range was supplied by you and not verified against a vulnerability database

## Expected Output Excerpt

```markdown
## Vulnerability Resolution Guide

The following transitive dependencies have known vulnerabilities. The table shows which direct dependency introduces each vulnerable package.

| Vulnerable Package | Current | Fixed Version | Severity | Introduced By (Direct Dep) | Recommended Action | Vulnerability ID |
|--------------------|---------|---------------|----------|----------------------------|--------------------|------------------|
| h11 | 0.14.0 | 0.16.0 | 🔴 CRITICAL | httpx (0.24.1) | ⬆️ Upgrade httpx → 0.29.0 (resolves h11 to 0.16.0) | [GHSA-vqfr-h8mv-ghfj](https://github.com/advisories/GHSA-vqfr-h8mv-ghfj) |
| urllib3 | 2.0.4 | 2.6.0 | 🟠 HIGH | requests (2.31.0) | ⚠️ Cannot resolve: upgrading requests still resolves urllib3 to 2.0.4 which does not satisfy >= 2.6.0 💡 Workaround: add `"urllib3>=2.6.0"` to `[tool.uv].constraint-dependencies` (✅ verified: resolves to 2.8.0) | [GHSA-2xpw-w6gg-jr37](https://github.com/advisories/GHSA-2xpw-w6gg-jr37) |
```

_(Resolved versions may change as new package versions are published.)_

## Contrast with other examples

| | `examples/sample-project` | `examples/suggest-fix-project` | `examples/abandoned-packages-project` |
|---|---|---|---|
| Vulnerable packages | All **direct** dependencies | All **transitive** dependencies | None (focused on abandonment) |
| Resolution Guide | Not shown (no transitive CVEs) | Shown with Recommended Action | Not shown |
| `--suggest-fix` output | No upgrade advice | Upgradable + Unresolvable cases | Not focused |
| `--check-abandoned` demo | Partial | ❌ Not focused | ✅ Yes (4 packages, always flagged) |

Use `sample-project` to explore the basic CVE check and `--check-license` features.
Use this project to explore the `--suggest-fix` Upgrade Advisor feature.
Use `abandoned-packages-project` to explore `--check-abandoned` in isolation with guaranteed output.
