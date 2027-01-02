# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [4.5.0] - 2027-01-02

### Added
- **`--export-vex`: export vulnerability suppressions as a CycloneDX VEX document** — instead of an SBOM, writes a CycloneDX 1.7 VEX JSON document (to stdout, or to `--output`) with one `vulnerabilities[]` entry per suppression: each config-file `ignore_cves` / `--ignore-cve` entry, and each `--baseline` entry with its package in `affects[]`. Every entry is marked `not_affected`; when an `ignore_cves` reason names a CycloneDX justification (e.g. "not reachable" → `code_not_reachable`), the justification is added and the reason is kept as `detail`. `metadata.component` uses the same bom-ref as the project's CycloneDX SBOM. The mode reads no dependency data beyond the project's own version and makes no network requests; with nothing suppressed it writes a valid document with an empty `vulnerabilities` array. Scan checks, filters, `--format`, `--diff`, `--incident`, and `--workspace` are rejected with it (exit 2). CLI-only (no config key). Progress messages are localized with `--lang ja` (#1247, #1409, #1410, #1411, #1412)
- **`--check-minimum-elements <PROFILE>` / `check_minimum_elements`: check the collected SBOM data against a regulatory minimum-elements profile** — the check covers the data uv-sbom gathers for the SBOM (what the CycloneDX JSON output carries); profiles are `cisa2026` (CISA 2026 Minimum Elements), `bsi` (BSI TR-03183-2), and `cra` (EU Cyber Resilience Act). With `--format markdown`, a "Minimum Elements Check" section lists each field the profile requires (supplier name, component name, version, unique identifier, dependency relationship, author of SBOM data, timestamp, and for `bsi`/`cra` component hashes, plus license information for `bsi`) as present (✓), present for only some components (◐), or missing (✗). Supplier name and author of SBOM data are always reported as missing, because uv-sbom does not collect supplier or author information (it records only the generating tool). The section is omitted when the option is not set. The check is informational and does not change the exit code. Localized with `--lang ja` (#1248, #1405, #1406, #1407)
- **CycloneDX JSON output now records generation context** — `metadata.properties` carries `uv-sbom:git-commit` (when run inside a git repository), `uv-sbom:lockfile-sha256`, and `uv-sbom:uv-version` (when `uv` is available). A value that cannot be determined is omitted rather than reported as an error (#1248, #1404)

### Changed
- **The Markdown "Fresh Releases" table now shows whether each package is a direct or transitive dependency** — a new Type column ("Direct dependencies" / "Transitive dependencies"; `--lang ja`: 直接依存パッケージ / 間接依存パッケージ) sits after Version, matching the Yanked and Abandoned sections. A direct dependency can be pinned right away, while a transitive one needs a constraint or a parent upgrade. SARIF output is unchanged (#1344)
- **CycloneDX JSON output now declares `specVersion` 1.7** (ECMA-424 2nd edition) instead of 1.6. CycloneDX 1.7 is backward-compatible with 1.6 and every field emitted before is kept; consumers that pin `specVersion` to `"1.6"` need to accept `"1.7"` (#1248, #1403)

### Fixed
- **`--diff --check-cve` no longer sends non-PyPI packages to OSV** — packages sourced from git, direct URLs, local paths, or private registries are now excluded from the CVE delta queries for both the base and current lock file, matching `--check-cve` (#1283). The dependency diff itself still lists them (#1393)
- **License policy matching now handles compound SPDX expressions and rejects invalid patterns** — License allow/deny patterns are matched against components of `AND` / `OR` expressions (case-insensitive operators), so `--license-deny "GPL*"` catches `MIT AND GPL-3.0-only`; deny matches on any component and allow lists accept an allowed `OR` branch. Empty patterns and bare `*` are now rejected as config/CLI errors instead of being silently dropped. Patterns still use the identifier spelling from PyPI metadata; common aliases such as `GPLv3` are documented as not normalized. (#1280)
- **Output and baseline files are now written atomically** — `FileSystemWriter` and `BaselineFileRepository::save` now write to a temporary file in the same directory, sync it, and rename it over the destination instead of using `fs::write`. A crash or failed write leaves the existing file intact rather than truncating it in place, and replacement creates a new file instead of modifying the existing inode. (#1286)
- **Control characters and bidi overrides are stripped from stderr and formatter output** — Added the shared `sanitize_control_chars` helper in `src/shared/security.rs` and applied it to workspace member names, workspace aggregate summaries, progress reporter messages, OSV/EPSS/KEV warnings, incident formatter external-data fields, Markdown table cells, and `uv`/`git` stderr forwarding. ANSI escape sequences, C0/C1 control characters (except newline and tab), and Unicode bidi overrides/isolates no longer pass through, while legitimate Unicode text is preserved. (#1306)
- **Markdown escaping now covers diff and incident formatter cells** — Diff change and CVE delta rows now escape every table cell, incident formatter advisory and external-data fields use the shared cell escaper, `*`, `_`, and `~` are escaped to prevent emphasis/strikethrough injection, and long PyPI descriptions are truncated in Markdown tables. (#1305)
- **Vulnerability IDs in baselines and ignore lists are now matched case-insensitively** — Lowercase and mixed-case IDs such as `cve-2024-001` now match `CVE-2024-001`, and baseline files normalize IDs to uppercase on load and save. `--update-baseline` now merges current findings into the existing baseline file instead of replacing and dropping previously recorded entries. (#1284)
- **URL credentials in query strings and subprocess stderr are now masked** — `redact_url_credentials` now masks values of sensitive query keys (`token`, `access_token`, `key`, `api_key`, `secret`, `password`, `passwd`, `auth`), strips URL fragments, and removes userinfo even when the password contains `@` or the host starts with a non-alphanumeric character. The same masking is applied to `uv` and `git` stderr before it is relayed in errors. (#1304)
- **CycloneDX JSON output now writes lowercase severity values** — `vulnerabilities[].ratings[].severity` was emitted in uppercase (`"HIGH"`, `"UNKNOWN"`), but the CycloneDX schema defines it as a lowercase enum (`critical`, `high`, `medium`, `low`, `info`, `none`, `unknown`), so consumers that validate the BOM strictly rejected documents containing vulnerabilities. Severity values are now lowercase enum members; Markdown and other formatters keep their current labels. Consumers that matched the uppercase values in CycloneDX output need to switch to lowercase (#1420)

### Security
- **Files read through the hardened file reader can no longer be swapped for a symlink or FIFO between validation and opening** — on Unix, `uv.lock`, `pyproject.toml`, baseline, and config files are now opened with `O_NOFOLLOW | O_NONBLOCK`, and the opened file's device and inode must match the validated path. A symlink swapped in after the checks is rejected instead of followed, a swapped-in FIFO is rejected without blocking, and a same-size replacement file is detected. Error messages are unchanged; non-Unix platforms keep their current behavior (#1414)

## [4.4.0] - 2026-12-26

### Added
- **SARIF 2.1.0 output format** — `--format sarif` produces a SARIF 2.1.0 JSON log with one run, one `uv.lock` artifact, and results for all enabled checks (vulnerabilities, license compliance, yanked packages, abandoned packages, Python compatibility, non-PyPI sources, and fresh releases). Each finding type maps to a distinct SARIF rule with a stable `ruleId`. SARIF output is available in single-project mode; `--workspace`, `--diff`, and `--incident` reject it with a localized error (exit 2). Selectable via CLI `--format sarif` or config key `format: sarif` (#1253, #1313, #1314, #1315, #1343)
- **`--check-fresh-releases` / `check_fresh_releases`: warn about locked versions published to PyPI very recently** — a cooldown guard against freshly published supply-chain compromises, which are often found and pulled within days of release. A locked version uploaded within the last `--fresh-release-days` days (config key `fresh_release_days`, default 7) is listed in a "Fresh Releases" Markdown section with its package name, version, upload date (UTC), and days since release, and counted as a warning row in the Summary table. When nothing is found, neither the section nor the row appears. With `--workspace`, each member's SBOM lists its own fresh releases and the aggregate summary names the affected members. Localized with `--lang ja`. Warning-level only: findings do not change the exit code (#1245, #1308, #1309, #1310, #1311)

### Security
- **Config file loading now uses the hardened shared file reader** — `--config` and the auto-discovered `uv-sbom.config.yml` are read through the same symlink, special-file, and size checks as `uv.lock`, and every file read through that path is now capped at its size limit even if the file grows after validation, closing a check-then-read race. Symlinked, FIFO/device, and over-1 MiB config files are still rejected with the same top-level error messages; the hint for an oversized `uv.lock` now reads "verify that the path points to the intended file" (#1301)
- **Update transitive dependencies to resolve 12 RustSec advisories** — `cargo update` patches h2 (RUSTSEC-2026-0258), quinn-proto (RUSTSEC-2026-0338/0339/0340/0341/0342/0523/0524), quinn-udp (RUSTSEC-2026-0538), rustls-webpki (RUSTSEC-2026-0382), url (RUSTSEC-2026-0592), webpki-root-certs (RUSTSEC-2026-0383), and rustix (RUSTSEC-2026-0486). No direct dependency changes (#1360)

### Fixed
- **`--workspace --check-license --format json` now prints the "no effect" warning on stderr** — previously workspace mode skipped the startup warning that tells users `--check-license` has no effect with JSON format, unlike single-project mode. The localized warning is now printed before SBOM generation begins (#1390)
- **The `suggest_fix: true` config warning is now localized** — the warning printed when `suggest_fix: true` is set in the config file without `--suggest-fix` on the CLI was hardcoded in English. It now respects `--lang ja` (#1297)
- **`--init --workspace` is now rejected with an argument error (exit 2)** — previously `--init` was silently ignored and the run performed a full workspace scan, writing every member's SBOM file instead of creating the config template. The combination now fails before any file is written; `--init` alone and `--workspace` alone are unchanged (#1354)
- **SARIF artifact and result location URIs now point to the scanned `uv.lock` relative to the git repository root** — for a project in a subdirectory (`--path sub/project`), the URI becomes `sub/project/uv.lock` so GitHub Code Scanning alerts link to the correct lockfile. Outside a git repository, the location falls back to `uv.lock`. Fingerprints are unchanged (#1336, #1348)
- **`--workspace` now exits 1 when any member has findings** — previously workspace mode ignored every member's findings and exited 0 (or 3 for an incomplete vulnerability check, #1278), so CI gates using `--workspace` always passed. The run now exits 1 when any member has a finding that would make a single-project run exit 1: a vulnerability above the threshold, a license policy violation, an abandoned package, or a yanked package. Exit code 3 still applies when no member has a confirmed issue but some vulnerability could not be evaluated. All member SBOMs and the summaries are still written before the process exits. CI pipelines that run `--workspace` and passed despite findings will now fail. `--baseline`, `--dry-run`, `--suggest-fix`, and `--verify-links` are now rejected with an argument error (exit 2) when combined with `--workspace`, instead of being silently ignored — previously `--workspace --dry-run` still wrote every member's SBOM file (#1277)
- **`uv-sbom-bin` (PyPI) no longer fails its first-run install on Windows when output is piped or redirected** — the Python wrapper printed emoji status lines, which raise `UnicodeEncodeError` when Windows encodes a piped stdout as cp1252 (for example in CI). The error fired right after checksum verification, so the binary was never extracted and every piped run failed the same way. The wrapper's status lines are now plain ASCII (#1307)
- **The Markdown Summary table no longer breaks when a check is skipped** — "check skipped" notes were written in the middle of the table, so every row after them rendered as plain text (for example "Yanked packages" with `--check-yanked` but without `--check-abandoned`, or "License violations" with `--no-check-cve`). All rows now stay in one table and the notes follow it (#1342)
- **`--workspace` now warns when the config key `baseline_file` is ignored** — workspace mode does not support vulnerability baselines, but a `baseline_file` set in the config file was dropped without any message. A warning on stderr (localized with `--lang ja`) now says that the key is ignored. Member SBOMs, summaries, and the exit code are unchanged (#1353)
- **`--diff` now rejects `--baseline` with an argument error (exit 2) and warns when the config key `baseline_file` is set** — previously `--baseline` and `baseline_file` were silently ignored in diff mode, so a user expecting baseline suppression got an unfiltered report with no explanation. The CLI-level conflict gives an immediate error; a config-file baseline prints a localized warning on stderr and the diff report and exit code are unchanged (#1366)
- **`--license-allow` / `--license-deny` no longer reset the config's `license_policy.unknown` to `warn`** — when CLI lists replaced the config `allow`/`deny` lists, a config `unknown: deny` (or `allow`) was silently dropped, so packages with no detectable license (for example git, URL, or private sources) passed the check. The config's `unknown` handling is now kept. CI pipelines that combine `unknown: deny` with CLI lists will now fail (exit 1) on packages with no license. `--check-license` with no allow/deny list now prints a warning on stderr (localized with `--lang ja`) that no license is flagged by name; it is not printed when `unknown` is `deny` or with JSON output (#1279)
- **`--output` now rejects paths whose parent directory chain contains an escaping symbolic link** — the previous validation called `canonicalize()` on the parent directory but never compared the result to the original, so a symlink in a parent component was silently followed. The check now walks each parent component with `symlink_metadata` and rejects any symlink whose target resolves outside its containing directory (e.g. `evil_link -> /etc`). System-managed symlinks that stay within the same directory tree (e.g. macOS `/var -> /private/var`) are allowed. The same validation is applied to `--baseline` file writes. The existing check that rejects a symlink at the output path itself is unchanged (#1281)
- **`uv lock` subprocesses now work through HTTPS proxies** — `sanitize_command_env` cleared all environment variables except a minimal allowlist, which stripped `SSL_CERT_FILE` and `HTTPS_PROXY`. In proxy environments (e.g. corporate proxies, CI containers) this caused `uv lock --upgrade-package` to fail with TLS `UnknownIssuer` errors. The proxy/TLS variables (`SSL_CERT_FILE`, `HTTPS_PROXY`, `https_proxy`, `NO_PROXY`, `no_proxy`) are now passed only to the `uv` subprocess — `git` subprocesses retain the stricter allowlist since they perform no network access in uv-sbom (#1379)
- **The CVE check no longer sends non-PyPI package names and versions to OSV** — packages sourced from git, direct URLs, local paths, private registries, or workspace members were queried against `api.osv.dev` as if they were PyPI packages, which leaked internal package names to a third-party service and could report advisories for an unrelated public package of the same name. Only PyPI-sourced packages are now checked for vulnerabilities; non-PyPI packages are still listed in the SBOM. Results and exit codes for PyPI-sourced packages are unchanged. `--diff`'s CVE delta is not yet covered (#1393) (#1283)

## [4.3.1] - 2026-12-16

### Security
- **Subprocess environment sanitization and command-input validation (GHSA-vpfc-rg92-8q44, medium)** — child processes (`uv`, `git`) now run with a cleared environment that re-adds only a safe allowlist (`PATH`, `HOME`, `TMPDIR`, `TEMP`, `TMP`, `SYSTEMROOT`), preventing injected variables such as `UV_INDEX_URL` or `GIT_DIR` from altering their behavior. Package names passed to `uv lock --upgrade-package` are validated against PEP 508 charset rules and rejected if they start with `-`, blocking CLI option injection
- **Config auto-discovery hardened against untrusted repositories (GHSA-vwxh-jjwq-228c, high)** — config file discovery now walks only from the project directory upward (never crossing filesystem boundaries) and validates that the resolved config path is within the project root, preventing a malicious repository from planting a config file that disables security checks. Config-derived `suggest_fix` is now ignored (`--suggest-fix` CLI flag required). Config file loading rejects symlinks and non-regular files. CVSS threshold values are validated to the 0.0–10.0 range
- **Workspace member path traversal prevention (GHSA-gc7f-pj5j-whp9, high)** — workspace member paths declared in `uv.lock` are now validated with a two-tier check (lexical `strip_prefix` + filesystem `canonicalize`) to ensure they stay within the workspace root. Members with `..` traversal or symlink escapes are silently filtered out, preventing arbitrary file writes to directories outside the workspace. Output and baseline file writers reject symlinks
- **Binary download integrity verification and safe extraction (GHSA-2wcv-3w64-c4w5, high)** — the Python wrapper (`uv-sbom-bin`) now verifies SHA256 checksums of downloaded binaries against a `checksums-sha256.txt` release asset before installation. Archive extraction validates that all paths stay within the destination directory (zip-slip protection) and rejects symlinks and hardlinks in tar archives. The release workflow generates and publishes the checksum file alongside binaries. Checksum verification is fail-closed
- **Multiple input sanitization hardening (GHSA-4j69-fvx9-qmvm, medium)** — Markdown table cell escaping now neutralises link injection (`[text](url)`), image injection (`![alt](url)`), backtick escaping, and control characters. URL credentials in non-PyPI package source locations are redacted before output. Config file loading rejects files larger than 1 MiB (billion-laughs defense). Dependency path enumeration is capped at 1,000 paths and BFS queue at 100,000 entries to prevent excessive output on adversarial dependency graphs. `find_paths_to` returns structured `PathSearchResult` so callers can distinguish truncated searches from empty results

### Fixed
- **A vulnerability whose OSV details cannot be fetched is no longer dropped from the results** — previously a failed detail request (HTTP error, timeout, or invalid response) only printed a warning, so a scan could exit 0 although OSV had reported the vulnerability. The finding is now listed with severity `UNKNOWN` in the Markdown, CycloneDX JSON, and `--diff` output, and the run exits 3 ("incomplete", the same as a failed OSV batch query) unless a confirmed issue already makes it exit 1. `--workspace`, where confirmed issues do not affect the exit code, also exits 3 for such findings after writing all member SBOMs. A malicious-package advisory (`MAL-*`) without details is treated as a confirmed issue. `--update-baseline` does not record `UNKNOWN` findings (#1278)
- **Vulnerabilities are no longer lost when OSV answers a batch query only partially** — every page of a paginated result is now fetched, and a response that does not answer every package is an error (exit code 3) instead of being read as "no vulnerabilities" (#1293)

## [4.3.0] - 2026-12-14

### Added
- **MAL-aware verdicts and removal guidance in `--incident` mode** — when evaluating a malicious-package advisory (`MAL-*` ID), `--incident` now skips the release-status lookup and dry-run simulation (meaningless for malware) and produces removal-focused guidance ("remove immediately and audit your environment") instead of generic upgrade advice. The verdict is `AffectedNoFix` (exit code 4) with a `malicious_package_removal` guidance tag in JSON output. Fully localized with `--lang ja`. In CycloneDX JSON output, each malicious-package advisory now carries a `uv-sbom:advisory-type` vulnerability property with value `malicious`, so downstream tools can tell malware (remove the package) from an ordinary vulnerability (upgrade it); regular vulnerabilities get no such property (#1246, #1265, #1266)
- **Version jump labels (major/minor/patch) across vulnerability output** — the magnitude of the version jump from the current version is now shown in three places: the Resolution Guide's Fixed Version cell (e.g. `2.0.7 (major)`), the Upgrade Advisor's Recommended Action column (e.g. `resolves h11 to 0.16.0, minor`), and `--incident` Patch status and JSON `version_jump` field (e.g. `fixed in 2.0.6 (patch)`). Decided by the first PEP 440 release segment that differs (a different epoch counts as major; pre/post/dev suffixes are ignored). Calendar-versioned packages (first release segment ≥ 2000, e.g. `certifi`) and unparseable versions get no label. Labels are localized with `--lang ja` (#1191, #1268, #1269, #1270)
- **Localized `--help` output** — the help language is chosen before the arguments are parsed, from `--lang`, then the `LC_MESSAGES` and `LANG` environment variables (e.g. `LANG=ja_JP.UTF-8`), defaulting to English; `--lang en` forces English help on a Japanese system. With a Japanese locale (or `--lang ja`), the program description, section headings, every option description, and the built-in `-h, --help` and `-V, --version` descriptions are shown in Japanese. The config file's `lang` key does not affect `--help`, and English help output is unchanged (#1190, #1234, #1235, #1236, #1237, #1259)

### Fixed
- **`--check-cve` / `--suggest-fix` no longer report a GIT commit SHA or another release line's backport as the "Fixed Version"** — the fixed version is now taken only from PyPI `ECOSYSTEM` ranges that contain the locked version (the smallest fix above it), the same rule `--incident` uses. Previously the first `fixed` event of any range was used, so e.g. certifi 2023.7.22 showed a commit SHA for PYSEC-2024-230 and urllib3 2.0.4 showed 1.26.19 for GHSA-34jh-p97f-mpxf, producing invalid constraints and no-op upgrade advice in the Vulnerability Resolution Guide. An advisory with no matching fix now shows no fixed version (#1218)

## [4.2.0] - 2026-12-06

### Added
- **`--check-yanked` / `check_yanked`: report locked versions that were yanked on PyPI** — lists each yanked package with version, direct/transitive status, and the maintainer's reason; exits 1 when any are found (#1157, #957)
- **`lang` config key for persistent output language setting** — set `lang: ja` in `uv-sbom.config.yml` to avoid passing `--lang ja` on every invocation; CLI `--lang` still takes precedence over the config value (#1188)

### Changed
- **CVSS v3 scores are now computed with the RustSec `cvss` crate per the FIRST specification** — v3.0 and v3.1 vectors use the same specification-conformant implementation as v4.0, including the version-specific rounding (v3.1's integer-based `Roundup`). Some scores could differ by 0.1 from earlier releases where the previous implementation's float rounding deviated from the spec; an exhaustive comparison over every v3.0/v3.1 Base vector found no such case. Parsing is now as strict as for v4.0: lowercase metrics are accepted, and a vector with an unknown, duplicate, or malformed metric is no longer scored, so the next severity source is used instead (#960)
- **Japanese CLI output (`--lang ja`) now uses the same terms as the Japanese documentation** — 「閾値」→「しきい値」, 「修正版」→「修正バージョン」, and 「廃止パッケージ」→「放置パッケージ」 in progress messages, report sections, and incident verdicts. Scripts that match the old Japanese strings need updating (#1184)

## [4.1.0] - 2026-11-21

### Added
- **Suggest `constraint-dependencies` entry for unresolvable transitive vulnerabilities under `--suggest-fix`** — when a direct dependency upgrade cannot resolve a transitive CVE, the tool now suggests adding a `[tool.uv] constraint-dependencies` entry and verifies it via `uv lock` dry-run simulation (#956, #1117)

### Fixed
- **Config `severity_threshold` typos are now rejected instead of silently disabling threshold filtering** — an unrecognized value (e.g. `HIHG`) produces a config error naming the bad value and the accepted values (`low`, `medium`, `high`, `critical`), localized for `--lang ja` (#1079)

## [4.0.0] - 2026-11-08

### Added
- **Incident response for a single advisory (`--incident <ID_OR_RANGE>`)**
  - Answer "am I affected, is the patch out, and what do I run?" in one command
  - Pass a GHSA, PYSEC, CVE, OSV, or MAL ID; a CVE ID is resolved to its GHSA/PYSEC record automatically
  - The report lists each affected package with its locked version, dependency paths, whether the fix is released on PyPI, and a copy-paste `uv lock --upgrade-package <name>==<fixed>` + `uv sync` command verified by a dry-run resolution (`uv.lock` is never modified)
  - When a direct dependency's pin blocks the upgrade, the report says to relax its version requirement in `pyproject.toml` (JSON guidance `kind`: `direct_pin_blocks_upgrade`)
  - Exit codes: `0` not affected, `1` fix released, `4` no released fix, `3` unknown advisory ID
  - `--exclude`, `--exclude-groups`, and `--production-only` scope the check
  - With `--workspace`, every member is checked in one run with a combined report (per-member verdicts and paths, shared patch status and command, "N of M members affected" line); the advisory and release status are fetched once and the dry-run runs against the workspace root
  - For an advisory not yet in OSV, pass a quoted affected range instead of an ID, e.g. `--incident "foo>=2.0,<2.3.2"` (`>=` introduced, `<` fixed, `<=` last affected); no OSV request is made and the report states the range was not verified. A malformed range exits `2`
  - Progress lines for the advisory fetch, release-status check, and dry-run are printed to stderr; stdout stays safe to pipe
  - Output format: Markdown by default, JSON with `--format json`
  - Fully localized for EN and JA (#962, #963, #964, #965, #966, #967, #968, #969, #982, #984)
- **`--workspace` and `--incident --workspace` warn about a virtual root's uncovered `[dependency-groups]`**
  - When a virtual workspace root declares dependency groups, packages reachable only through them appear in no member SBOM
  - A localized warning is printed to stderr naming each uncovered root group; stdout and member SBOM files are unchanged (#1002, #1009, #1010)

### Changed
- **An explicit `--format json` now overrides the config file's `format`**
  - Previously `--format json` was indistinguishable from passing no `--format` flag, so a config `format: markdown` silently won over it
  - Passing no `--format` flag still uses the config value, then the `json` default (#968)
- **`--exclude-groups` and `exclude_groups` match group names case- and separator-insensitively**
  - Names are normalized per PEP 735, so `--exclude-groups Lint` or `--exclude-groups type_check` now excludes `lint` / `type-check` instead of silently excluding nothing
  - Applies to single-project, `--workspace`, `--incident`, and `--incident --workspace` runs. Exact names behave as before (#1015)
- **CycloneDX vulnerabilities now include the OSV advisory summary as `description`**
  - Each entry in `vulnerabilities` gains the standard CycloneDX 1.6 `description` field when its OSV record has a summary; the text is not truncated (#1049)

### Deprecated
- **The default output format will change from JSON to Markdown in v5.0.0**
  - JSON is still the default in this release
  - When neither `--format` nor the config file's `format` key is set, a localized warning is printed to stderr; stdout is unchanged
  - Pass `--format json` (or set `format: json` in the config file) to keep JSON, or `--format markdown` to switch now
  - `--incident` mode, which already defaults to Markdown, prints no warning (#1070)

### Fixed
- **An invalid config-file `format` value was silently ignored**
  - A value like `format: markdwon` previously produced JSON output and suppressed the v5.0.0 default-format warning
  - It now fails with a localized config error naming the value (exit code `3`)
  - Applies to every mode that loads the config file. A config that relied on the old behavior must set `format: json` or remove the key (#1072)
- **Markdown table rows broke on text with carriage returns**
  - A PyPI description, license text, or advisory summary with CRLF endings left a raw `\r` in table cells
  - `\r\n` and lone `\r` are now replaced with a single space in every Markdown report table (#1051)
- **OSV malicious-package advisories (`MAL-`) are now always treated as critical**
  - Always fail the run regardless of `--severity-threshold` / `--cvss-threshold`
  - Never written to or suppressed by a vulnerability baseline
  - Counted in a dedicated "Malicious" summary row and shown in a dedicated block at the top of the vulnerability report (#1042, #1043, #1044, #1049, #953)
- **`--workspace` member SBOMs reported 0 direct dependencies**
  - Each member's SBOM now lists the member's declared dependencies as direct and reachable packages as transitive, with dependency paths in vulnerability details, `--suggest-fix`, and `--show-dependency-tree`
  - `--exclude-groups` no longer drops a member's runtime dependency that is also listed in an excluded group (#986)
- **`--workspace --exclude-groups` used one member's dependency groups for every member**
  - In revision-3 lockfiles, every member's groups were read from the alphabetically first member
  - Each member's groups are now read from its own `[package.dev-dependencies]` (#992)
- **`--workspace --production-only` missed dependency groups declared only by later members**
  - In revision-3 lockfiles, group names to exclude were taken from the first member only
  - The names are now the union over all members (#995)
- **`--workspace` member SBOMs left out dependency groups other than `dev` and listed sibling members' `dev` dependencies**
  - A member's SBOM now includes every one of its own dependency groups (not just `dev`), and only the runtime dependencies of sibling members it reaches (#997, #993)
- **`--workspace --exclude-groups` / `--production-only` ignored a member's own dependency groups when the workspace root declares `[dependency-groups]`**
  - Only workspace-wide groups could be excluded; a member's own groups (e.g. its own `lint` or `dev`) stayed in its SBOM
  - A member's groups are now the workspace-wide groups plus its own, merged per group name. Single-project mode is unchanged (#999)
- **`--workspace --exclude-groups` dropped a member's package that a non-excluded group also lists**
  - When a workspace-wide group and a member's own group list the same package, excluding only one of them removed it
  - A package is now dropped only when neither runtime dependencies nor any non-excluded group reaches it (#1001)
- **`--exclude-groups` dropped a package that a non-excluded group also lists (single project)**
  - When two dependency groups list the same package (e.g. `dev` and `lint` both list `ruff`), excluding only one removed it
  - A package is now dropped only when neither runtime dependencies nor any non-excluded group reaches it (#1005)
- **`uv_sbom_bin.__version__` always reported `1.0.0`**
  - The PyPI package hardcoded its module version since v1.0.0
  - It is now read from installed package metadata; an uninstalled source checkout reports `0.0.0+unknown` (#1033)

### Security
- **Updated `rustls` to 0.23.46**
  - TLS 1.3 traffic key update before exhaustion, secret removal from `Debug` output, HPKE sequence advancement fix (#1019)

## [3.3.0] - 2026-10-23

### Added
- **Vulnerability baseline for suppressing previously-accepted CVE findings**: New `--baseline <PATH>` flag (config key `baseline_file`) loads a JSON baseline file and suppresses matching vulnerability findings from the report. `--update-baseline` (requires `--baseline`) saves all current findings to the baseline file after SBOM generation, enabling a "review once, suppress forever" workflow for accepted risks. Conflicts with `--no-check-cve`. When findings are suppressed, the Markdown vulnerability section renders a footnote noting the suppressed count. Fully localized for EN and JA (#813, #936, #937, #938, #939, #940)

### Changed
- **Truncate long license text in Markdown output**: License strings exceeding 100 characters are now truncated with "..." in Markdown table cells (component inventory and license compliance tables). CycloneDX JSON output preserves the full untruncated text for compliance tooling (#934)

### Fixed
- **License field contained full license body text instead of SPDX identifier**: `LicensePriority::select_license` unconditionally preferred PyPI's legacy `license` field over `license_expression`, so packages like numpy (~45KB BSD text), h2, and dependency-injector had their full license body in the SBOM output. Priority order now prefers `license_expression` (SPDX identifier) first, then short `license` values, then classifiers, with full license text only as a last resort (#933)
- **CVSS v4.0-only advisories got no score, so `--cvss-threshold` never counted them**: `parse_cvss_score` (`src/adapters/outbound/network/osv_client/cvss.rs`) only understood CVSS v3 vectors, so an OSV record whose only CVSS entry was `CVSS:4.0/...` showed "N/A", fell below every `--cvss-threshold`, and took its severity from `database_specific.severity` or `None`. CVSS v4.0 Base vectors are now scored per the FIRST CVSS v4.0 specification via the RustSec `cvss` crate (Threat, Environmental, and Supplemental metrics are ignored), and an unparseable v3 entry now falls back to the v4 entry. v3 vectors are scored exactly as before and are still preferred when both are present (#958)

## [3.2.0] - 2026-10-10

### Added
- **Exploitability prioritization (EPSS + CISA KEV)**: New `--check-exploitability` flag (config key `check_exploitability`) enriches CVE results with FIRST.org EPSS percentiles and CISA Known Exploited Vulnerabilities (KEV) catalog status. Markdown output gains conditional "Exploited (KEV)" and "EPSS" columns in the vulnerability table and resolution guide, plus an EPSS/KEV attribution line. Fetch failures soft-fail (affected CVEs simply get no exploitability data). Conflicts with `--no-check-cve`. CycloneDX JSON output is out of scope. Fully localized for EN and JA (#812, #875, #876, #877, #878, #879, #880, #890)

### Changed
- **Vulnerability tables are sorted by exploitability**: Actionable and informational vulnerability lists are now ordered KEV-listed first, then by EPSS percentile, then by CVSS severity. Without `--check-exploitability`, ordering is by severity as before (#888)

### Security
- **`OsvClient` had no response-size guard, unlike other network adapters**: `src/adapters/outbound/network/osv_client/mod.rs`'s `fetch_batch` and `fetch_vulnerability_details` deserialized OSV API responses directly via `response.json()` with no upper bound, unlike `PyPiMaintenanceRepository`/`PyPiCompatibilityClient`, which both reject oversized responses before allocating memory. A malicious or misbehaving OSV endpoint (or a MITM, since TLS covers authenticity but not payload size) could force unbounded memory allocation. Both methods now go through a shared `read_bounded_bytes` helper applying the same two-stage guard as the sibling PyPI clients (`content_length()` pre-check, then a post-download `bytes.len()` check against a 10 MB limit), deserializing via `serde_json::from_slice` instead (#837)
- **`PyPiLicenseRepository` had no response-size guard, unlike other network adapters**: `src/adapters/outbound/network/pypi_client.rs`'s `fetch_from_pypi` deserialized PyPI API responses directly via `response.json()` with no upper bound — the same class of gap fixed for `OsvClient` in #837, but on the most frequently invoked network call in the codebase (once per package on every SBOM generation). `fetch_from_pypi` now applies the same two-stage guard as the sibling PyPI clients (`content_length()` pre-check, then a post-download `bytes.len()` check against a 10 MB limit), deserializing via `serde_json::from_slice` instead (#852)
- **Two-stage response-size guards did not actually bound memory for responses without `Content-Length`**: the guard pattern shared by `OsvClient`, `PyPiLicenseRepository`, `PyPiMaintenanceRepository` and `PyPiCompatibilityClient` buffered the entire body via `response.bytes().await` before its post-download `bytes.len()` check could run, so a `Transfer-Encoding: chunked` response was only rejected *after* the full payload had already been read into memory. A new shared `crate::shared::response_size_guard::read_bounded_bytes` reads the body via `response.bytes_stream()`, aborting as soon as the running total exceeds the caller-supplied limit; the `content_length()` pre-check is retained as a fast-path rejection (#858). All four clients are now migrated onto it, closing this gap for `fetch_batch`/`fetch_vulnerability_details`, the abandoned-package maintenance endpoint, the target-Python compatibility endpoint, and the license-metadata endpoint (#853, #859, #860, #861, #862)
- Updated `rustls` to 0.23.45 to fix GHSA-2mjx-qc3c-rqvc (TLS 1.3 handshake messages incorrectly accepted across encryption level boundaries); this also bumps `aws-lc-rs` to 1.18.1, `aws-lc-sys` to 0.45.0, and `rustls-webpki` to 0.103.15

### Fixed
- **`EpssKevClient`'s EPSS/KEV fetch-failure warnings bypassed the i18n catalog**: `src/adapters/outbound/network/epss_kev_client/mod.rs` printed two hardcoded English `eprintln!` warnings ("Warning: EPSS fetch failed for batch {}: {}" and "Warning: KEV catalog fetch failed: {}") when the EPSS API or CISA KEV catalog fetch failed, regardless of `--lang`. `EpssKevClient` now carries a `Locale` field (set at construction from the already-resolved CLI/config locale, matching the precedent in `OsvClient`) and routes both warnings through new `warn_epss_fetch_failed`/`warn_kev_fetch_failed` `EN_MESSAGES`/`JA_MESSAGES` keys (#905)
- **Empty-after-filtering and missing-`pyproject.toml` errors bypassed the i18n catalog**: `GenerateSbomUseCase::apply_exclusion_filters` (`src/application/use_cases/generate_sbom/filtering.rs`) and `FileSystemReader::read_project_name` (`src/adapters/outbound/filesystem/file_reader.rs`) raised hardcoded-English `anyhow::bail!()` errors regardless of `--lang`. The first is now routed through a new `error_all_packages_excluded` `EN_MESSAGES`/`JA_MESSAGES` key. The second now returns a typed `ProjectConfigError::PyprojectNotFound` (port layer, English `Display` unchanged), localized via a new `error_pyproject_not_found` key in `analyze_dependencies_if_requested`, where `Locale` is in scope; no `ProjectConfigReader` trait signature changed (#870)
- **`apply_exclusion_filters`'s excluded-count progress message and unmatched-pattern warning bypassed the i18n catalog**: `GenerateSbomUseCase::apply_exclusion_filters` (`src/application/use_cases/generate_sbom/filtering.rs`) printed hardcoded-English `--exclude` progress ("🚫 Excluded {} package(s) based on filters") and warning ("⚠️  Warning: Exclude pattern '{}' did not match any dependencies.") lines regardless of `--lang`. Both are now routed through new `progress_packages_excluded`/`warn_exclude_pattern_unmatched` `EN_MESSAGES`/`JA_MESSAGES` keys; English output is unchanged (#899)
- **`fetch_with_retry` retried permanent response-size-guard rejections and URL-validation failures**: `src/shared/http_retry.rs`'s `fetch_with_retry` treated all errors as transient and retried up to `MAX_RETRIES` times, even for deterministic failures such as oversized-response rejections from `read_bounded_bytes` and `validate_url_component` rejections. A new `PermanentError` marker type and `permanent()` constructor allow call sites to flag non-retryable errors; `fetch_with_retry` now short-circuits on the first `PermanentError` via `downcast_ref`, eliminating up to 2 wasted HTTP round-trips per permanent failure (#855)
- **`--check-exploitability` produced zero exploitability data for PyPI packages**: OSV API returns GHSA-*/PYSEC-* as primary vulnerability IDs for PyPI packages, with CVE IDs only in the `aliases` field. Since the EPSS API and CISA KEV catalog only accept CVE-pattern IDs, the `EpssKevClient::is_cve_id()` filter rejected all non-CVE primary IDs, producing no EPSS/KEV results. The `Vulnerability` domain type now carries an `aliases` field propagated from the OSV response, and `enrich_exploitability_if_requested` extracts CVE IDs from both primary IDs and aliases for the exploitability lookup, mapping results back via alias fallback (#889)
- **`src/config.rs`'s error payloads (config template generation, config file load/parse, validation) bypassed the i18n catalog**: `generate_config_template`, `load_config_from_path`, and `validate_config` used hardcoded-English `anyhow::bail!()`/`.with_context()` calls, so `--lang ja` users saw a localized error frame wrapped around an English error body. These now return a typed `ConfigError` enum rendered in the caller's locale by a new `src/cli/error_display.rs`, via 6 new `EN_MESSAGES`/`JA_MESSAGES` keys (#834)
- **`run_workspace`'s no-workspace-members error bypassed the i18n catalog**: `src/main.rs`'s `--workspace` mode printed a hardcoded English `anyhow::bail!()` ("No workspace members found. Is this a uv workspace?") when run against a directory with no workspace members, regardless of `--lang`. Now routed through a new `error_no_workspace_members` `EN_MESSAGES`/`JA_MESSAGES` key (#833)
- **`DependencyAnalyzer` (domain layer) performed direct `eprintln!` I/O with hardcoded English text**: `src/sbom_generation/services/dependency_analyzer.rs`'s `collect_transitive_deps` printed a hardcoded English recursion-depth-guard warning ("Warning: Maximum recursion depth ({}) reached for package '{}'. Dependency chain may be truncated.") directly to stderr, violating both the "domain layer has no I/O" architecture invariant and the i18n catalog — the same class of defect fixed for `CveFilter` in #826. `DependencyAnalyzer::analyze` now returns `(DependencyGraph, Vec<TruncatedChainRecord>)`, threading a pure-data accumulator through `collect_transitive_deps`'s recursion instead of printing; the actual localized printing moved to `GenerateSbomUseCase`'s `analyze_dependencies_if_requested` (application layer, `filtering.rs`, where `Locale`/`Messages` are in scope), using a new `warn_dependency_chain_truncated` i18n key (#830)
- **`OsvClient`'s per-vulnerability detail-fetch failure warning bypassed the i18n catalog**: `src/adapters/outbound/network/osv_client/mod.rs` printed a hardcoded English `eprintln!` ("Warning: Failed to fetch details for {}: {}") when the OSV detail-fetch endpoint failed for a given vulnerability ID, regardless of `--lang`. `OsvClient` now carries a `Locale` field (set at construction from the already-resolved CLI/config locale, matching the precedent in `FileSystemWriter`) and routes the warning through a new `warn_vuln_detail_fetch_failed` `EN_MESSAGES`/`JA_MESSAGES` key (#825)
- **`resolve_suggest_fix`'s preflight warnings bypassed the i18n catalog**: `src/cli/runner.rs`'s `resolve_suggest_fix` printed two hardcoded English `eprintln!` warnings (missing `uv` CLI, missing `pyproject.toml`) regardless of `--lang`, the same class of defect fixed for `main.rs`/`config.rs` in #817. Both are now routed through new `warn_suggest_fix_requires_uv`/`warn_suggest_fix_requires_pyproject` `EN_MESSAGES`/`JA_MESSAGES` keys (#824)
- **`print_startup_warnings` gated the `--check-license`/`--verify-links` JSON-format warnings on the raw CLI `args.format` instead of the resolved `MergedConfig.format`**: a user who set `format: markdown` only via the config file (no `--format` flag) still saw the spurious "has no effect with JSON format" warning, even though the actually-resolved output format was Markdown. The warning now gates on the resolved format, so it only fires when the output truly ends up as JSON (#822)
- **`print_startup_warnings` gated the `--check-license` JSON-format warning on the raw CLI `args.check_license` instead of the resolved `MergedConfig.check_license`**: the symmetric false-negative of #822 — a user who enabled `check_license: true` only via the config file (no `--check-license` flag) got no warning at all under a resolved JSON format, even though the license check silently ran with no visible effect. `print_startup_warnings` now takes `check_license`/`verify_links` as plain `bool`s sourced from `merged.check_license` and `args.verify_links` respectively, instead of `&Args` (#828)
- **`CveFilter` (domain layer) performed direct `eprintln!` I/O with hardcoded English text**: the ignored-CVE warning ("Ignored {} for package {} (reason: ...)") was printed directly from `src/sbom_generation/domain/services/cve_filter.rs`, violating both the "domain layer has no I/O" architecture invariant and the i18n catalog. `CveFilter::apply` now returns the ignored CVEs as pure data (`IgnoredCveRecord`), plumbed through `VulnerabilityCheckResult::ignored_cves`; the actual localized printing moved to `GenerateSbomUseCase::execute` (application layer, where `Locale`/`Messages` are in scope), using new `warn_ignored_cve_with_reason`/`warn_ignored_cve_no_reason` i18n keys (#826)
- **Remaining hardcoded `eprintln!` strings in `main.rs`/`config.rs` bypassed the i18n catalog**: the `--check-license`/`--verify-links` startup-warning detail lines, the three duplicated error-chain printers (`--workspace`, `--diff`, and normal-mode failure paths — now deduplicated into a single `print_error_chain` helper), the `--init` success/failure messages, and the config-file unknown-field warning all printed hardcoded English regardless of `--lang`. All are now routed through `EN_MESSAGES`/`JA_MESSAGES`; the unknown-field warning specifically moved from `config.rs` (which has no `Locale`) to `cli::config_resolver::loader.rs`, keeping the `config` module free of any i18n dependency (#817)
- **Stale `--check-cve` warning printed with `-f json`**: `print_startup_warnings` still warned about the `--check-cve` flag (removed in v3.0.0, #304) having "no effect" with JSON format and claimed vulnerability data is not included in JSON output. Both claims were false — CycloneDX JSON has included a `vulnerabilities` array since #232 — so the warning misled every default JSON-format run (CVE checking is on by default) into thinking `--format markdown` was required to see vulnerability data. The warning block and its orphaned `warn_check_cve_no_effect` i18n key are removed entirely (#811)

## [3.1.0] - 2026-09-23

### Fixed
- **Config-load status messages bypassed the i18n catalog**: `--config <path>` and config file auto-discovery printed hardcoded English status messages regardless of `--lang`. Both messages are now routed through `EN_MESSAGES`/`JA_MESSAGES`, so `--lang ja` users see the localized text (#795)

### Added
- **Workspace aggregate summary**: `--workspace` now prints an additional "Workspace Aggregate Summary" section after the existing per-member table, showing monorepo-wide health across all members without opening every member's SBOM file — total actionable CVE count, which members have license policy violations, and which members have abandoned/non-PyPI/Python-incompatible packages flagged. A line only appears for a check that was actually enabled for the run (e.g. `--check-license`); a check that was not requested never prints a line, even an empty one. Fully localized for EN and JA (#737)
- **Dependency Tree Markdown section**: When `--show-dependency-tree` is set, Markdown output now renders a `## Dependency Tree` section showing the dependency graph as an ASCII-connector tree (`├──`/`└──`/`│`), one root per direct dependency with package name and version only (no duplicated license/description/hash data). `--dependency-tree-depth` (default: 3) controls how many levels below each root are expanded; branches cut off by the depth limit render a `... (truncated)` marker plus a trailing note naming the applied depth. The section is omitted entirely when `--show-dependency-tree` is not set. Fully localized for EN and JA (#782)

## [3.0.0] - 2026-09-07

### Breaking Changes
- **Removed the deprecated `--check-cve` CLI flag**: Deprecated in v2.0.0 (#307) when CVE checking became enabled by default, it had been a no-op that only printed a deprecation warning. Passing `--check-cve` now fails with a clap "unexpected argument" error (exit code 2). Remove it from your invocations — CVE checking remains on by default; use `--no-check-cve` to opt out, or set `check_cve: false` in `uv-sbom.config.yml`. The `check_cve` config key and `--no-check-cve` flag are unaffected (#304)

### Added
- **Dependency Explanation Markdown section**: When `--explain <PACKAGE>` is set, Markdown output now renders a `## Dependency Explanation` section reporting how the target package is included in the project — every direct-dependency path to it (rendered as a bullet list, one per path, all paths shown for diamond dependencies), a direct-dependency notice, or a not-found notice, including the compound case where a package is both a direct dependency and reachable via other paths. The section is omitted entirely when `--explain` is not set. Fully localized for EN and JA (#769)

## [2.8.1] - 2026-08-09

### Fixed
- **`--diff` Markdown output could break the CVE Delta table when a vulnerability summary contained a newline**: `diff_markdown_formatter.rs` escaped `|` in CVE summaries but not `\n`; a free-text OSV summary containing a literal newline would split the table row across lines and corrupt rendering. Now reuses the same `escape_markdown_table_cell` helper already used elsewhere in Markdown output, which handles both cases (#708)
- **Upgrade advisor's version comparison used a fragile hand-rolled comparator instead of `pep440_rs`**: `UpgradeAdvisor` silently dropped non-numeric dot-separated segments (e.g. `"v1.2.3"` lost its leading segment) and unconditionally treated any pre-release, dev, or post marker in the resolved version as failing to satisfy the fixed-version minimum, regardless of the actual release segment. Replaced with `pep440_rs::Version`, already used elsewhere in the codebase, which correctly implements PEP 440 ordering. As a result, e.g. `"2.0.8.post1" >= "2.0.7"` and `"2.1.0rc1" >= "2.0.0"` now correctly evaluate as satisfying the minimum (#709)

## [2.8.0] - 2026-07-26

### Security
- Updated `quinn-proto` to 0.11.16 to fix GHSA-4w2j-m93h-cj5j (remote memory exhaustion via unbounded out-of-order stream reassembly) (#698)

### Added
- `--target-python` CLI flag and `target_python` config key for specifying a target Python version, resolved as CLI > config > None and validated as a PEP 440 version before any network calls (#678)
- **Python version compatibility checking**: When `--target-python` is set, uv-sbom now queries PyPI for each locked package's `Requires-Python` constraint and reports packages incompatible with the target version via a stderr progress summary (e.g. `N package(s) incompatible with Python 3.8 (D direct, T transitive)`) and a Markdown section (#628, #679, #680, #681)
- **Python Compatibility Markdown section**: When `--target-python` is set, Markdown output now renders a `## ⚠️ Python {version} Compatibility Issues` section with a table of Package, Version, Requires-Python, and Type when incompatible packages are found, or a `## ✅ Python {version} Compatibility` "all clear" section when every package is compatible. The section is omitted entirely when `--target-python` is not set. Fully localized for EN and JA (#682)

## [2.7.0] - 2026-07-12

### Added
- `--check-non-pypi` CLI flag and `check_non_pypi` config key for opt-in non-PyPI package source detection (git, direct URL, private registries) — groundwork for #627
- **Non-PyPI Package Sources Markdown section**: When `--check-non-pypi` is active and non-PyPI packages are detected, a new `## ⚠️ Non-PyPI Package Sources` section is rendered in Markdown output after the Abandoned Packages section, showing a direct/transitive count summary, a table of Package, Version, Source Type, and Source, and an advisory note. The section is omitted entirely when the check is disabled or no non-PyPI packages are found. Local-path packages are intentionally excluded, consistent with existing source classification. Fully localized for EN and JA (#656, #660).
- `--check-non-pypi` documented in `README.md` and `README-JP.md`: new "Non-PyPI Source Detection" subsection with a "How it works" breakdown and example Markdown output, plus the flag added to the CLI options reference alongside previously-undocumented `--check-abandoned`, `--abandoned-threshold-days`, and `--diff` (#657).

## [2.6.0] - 2026-06-27

### Fixed
- **`--production-only` and `--exclude-groups dev` failed to exclude the `dev`-named group**: Packages listed under `[package.dev-dependencies]` with the group key `dev` were incorrectly added as children of the root project in the internal dependency map. This caused `GroupReachabilityAnalyzer` to treat them as production-reachable, so they were never excluded even though groups with other names (e.g. `test`) were correctly excluded. Fixed by removing the spurious dev-group edge injection; dev-group packages are now orphan roots in the dependency map as required by the group reachability algorithm (#645).
- **`--exclude-groups` and `--production-only` were silent no-ops on uv 0.4+ projects**: uv lockfile revision 3 (introduced in uv 0.4+) stores dependency-group roots in `[package.dev-dependencies]` within the project's `[[package]]` entry instead of the `[manifest.dependency-groups]` section read by the parser. The parser now falls back to reading `[package.dev-dependencies]` when no `[manifest.dependency-groups]` section is present, restoring group filtering for projects using modern uv versions (#640).

### Added
- **Group filter row in SBOM summary**: When `--exclude-groups` or `--production-only` is active, a "Dependency group filter" row is now rendered in the `## Summary` table of Markdown output, listing the excluded group names. The row is omitted when no group filtering is applied (#639).
- **`--exclude-groups` and `--production-only` CLI flags**: Exclude packages that are exclusively reachable through specified dependency groups. `--exclude-groups dev,test,lint` accepts a comma-separated list of group names; `--production-only` automatically discovers all non-default groups from `[manifest.dependency-groups]` in `uv.lock` and excludes them. The two flags are mutually exclusive. A corresponding `exclude_groups` config key is supported in `uv-sbom.config.yml`; CLI overrides config entirely (not merged). Implemented as part of the group-based SBOM filtering feature (#624).

## [2.5.0] - 2026-06-08

### Added
- **CVE Delta section in `--diff` output**: When `--diff` is used with CVE checking enabled, the Markdown output now includes a `## CVE Delta` section with separate tables for newly introduced and resolved vulnerabilities. The JSON output gains a top-level `cve_delta` key with `new` and `resolved` arrays. Both formatters omit the section when `--no-check-cve` is passed, preserving backward-compatible output (#600).
- **Severity and CVSS thresholds for `--diff` mode**: `--severity-threshold` and `--cvss-threshold` now filter CVE delta entries in `--diff` output. Only entries at or above the threshold appear in the `new` and `resolved` tables. A non-zero exit code is returned when new CVEs above threshold are introduced (#601).

### Fixed
- **`--lang` flag now applies to `--diff -f markdown` output**: Section headings, column headers, change-type labels, and CVE Delta labels are now rendered in the selected locale. Previously all strings were hardcoded English regardless of `--lang ja` (#615).
- **Progress indicator in `--diff` CVE lookup**: Running `uv-sbom --diff <ref>` now prints a progress message (`🔍 Fetching vulnerability information...`) to stderr before the OSV API calls begin, consistent with the UX in SBOM mode. No message is printed when `--no-check-cve` is passed (#611).
- **indicatif progress bar during CVE lookup in `--diff` mode**: The OSV vulnerability lookup in `--diff` mode now displays an indicatif spinner and per-package progress bar (identical to SBOM mode) for both the base and current lockfile phases. Previously the lookup silently waited with no progress feedback after the initial message (#613).

## [2.4.0] - 2026-05-21

### Added
- **Dependency Diff (`--diff`)**: New `--diff <REF_OR_PATH>` flag compares the current `uv.lock` against a base version. Accepts a git ref (branch, tag, or commit SHA) or a path to a `uv.lock` file. Outputs a diff report in Markdown or JSON format. Mutually exclusive with `--workspace` and `--init` (#581).
- Added `--check-abandoned` and `--abandoned-threshold-days <DAYS>` CLI flags with TOML config file support (#554). Accepts the flags and emits a localised notice; full detection logic ships in a follow-up issue.
- **Abandoned package detection**: When `--check-abandoned` is set, uv-sbom now fetches maintenance metadata from PyPI for every package, classifies inactive packages by threshold, and reports a summary of abandoned direct and transitive dependencies. Non-empty results contribute to a non-zero exit code (#555).
- **Abandoned Packages Markdown section**: When `--check-abandoned` is active, a new `## Abandoned Packages` section is rendered in Markdown output after License Compliance and before Resolution Guide, showing a table of Package, Version, Last Release, Days Inactive, and Type (Direct/Transitive). The Summary table includes an Abandoned packages row with ⚠️/✅ status, or a skipped notice when the check is not enabled. All strings are fully localized for EN and JA (#556).
- **Abandoned packages example**: Added `examples/abandoned-packages-project/` demonstrating `--check-abandoned` with genuinely unmaintained PyPI packages (docopt, nose, pep8, Paver) whose latest releases are more than 2 years old (#567).

## [2.3.0] - 2026-05-02

### Added
- **Dependency Chains subsection in Markdown Resolution Guide**: When at least one vulnerable package is introduced via a multi-hop dependency chain (chain length > 2), a "### Dependency Chains" subsection is now rendered after the vulnerability resolution table. Each chain is displayed as `` `node1` → `node2` → **`pkg version`** ⚠️ ``. The subsection is omitted when all vulnerabilities are direct introductions (#499)

### Security
- Updated `rustls-webpki` to 0.103.13 to fix GHSA-82j2-j2ch-gfr8 (DoS via panic on malformed CRL BIT STRING) (#508)

## [2.2.0] - 2026-04-18

### Added
- **`--workspace` flag**: Generate a combined SBOM across all members of a uv workspace in a single run (#443, #444)
- **Workspace config support**: `--init` config template now includes the `workspace` option (#456)

### Fixed
- **Workspace progress messages now localized**: Progress and summary output during `--workspace` runs respect `--lang ja` (#463, #468)
- **License compliance progress messages now localized**: Progress messages during license compliance checks respect `--lang ja` (#478)

### Security
- Updated `rustls-webpki` to 0.103.12 to fix GHSA-965h-392x-2mh5

## [2.1.0] - 2026-04-05

### Added
- **Markdown executive summary**: A new summary section is rendered at the top of Markdown output before the report header, providing an at-a-glance overview of the SBOM result (#388, #394)

### Fixed
- **Markdown formatter now prefers SPDX ID**: License names in Markdown output now use the canonical SPDX identifier instead of the raw license string when available (#395)
- **License violation count summary line translation**: The violation count line in the license compliance section was not translated; now properly localized for both `en` and `ja` (#412)

### Changed
- **SPDX ID mapping improvements**: Added missing BSD variants (`BSD-2-Clause-Patent`, `BSD-4-Clause`), corrected `LGPLv2`/`LGPLv2.1` mappings, and added fuzzy suffix normalization to handle edge cases in license string matching (#396)

## [2.0.1] - 2026-03-21

### Security
- Updated `aws-lc-sys` to 0.39.0 to fix GHSA-394x-vwmw-crm3 and GHSA-9f94-5g5w-gf6r

## [2.0.0] - 2026-03-15

### Breaking Changes
- **CVE check is now enabled by default**: Previously opt-in via `--check-cve`; now opt-out via `--no-check-cve` (#307)

### Added

#### Internationalization (--lang)
- **`--lang` CLI flag**: Switch output language between English (`en`) and Japanese (`ja`) (#293)
- **`Locale` enum and `Messages` struct**: Foundation for multilingual support (#292)
- **Localized `MarkdownFormatter`**: All Markdown output respects the selected locale (#294, #309)
- **Localized stderr progress and warning messages**: Progress output in `GenerateSbomUseCase` respects locale (#295, #308)
- **Localized transitive deps sub-header and vulnerability summary line** (#318)
- **E2E tests for `--lang` option** (#306, #319)
- **Integration tests and README docs for `--lang` option** (#296, #303)

### Changed
- **`--no-check-cve` flag**: Added as opt-out replacement; CVE check runs by default (#307)

## [1.3.0] - 2026-03-07

### Added

#### Upgrade Advisor (--suggest-fix)
- **`--suggest-fix` CLI flag**: New flag to suggest package upgrades that resolve known vulnerabilities (#265, #271)
- **`UvLockSimulator` outbound port**: Defines the port interface for uv lock simulation (#249)
- **`UvLockAdapter`**: Implements uv lock simulation by invoking `uv lock` with version constraints (#250)
- **`UpgradeRecommendation` domain model**: Enum representing upgrade simulation outcomes (#251)
- **`UpgradeAdvisor` domain service**: Simulates per-package version upgrades to find vulnerability-resolving versions (#252)
- **`GenerateSbomUseCase` integration**: Wires UpgradeAdvisor into the main use case pipeline (#254)
- **Formatter extensions**: Markdown and CycloneDX formatters now render upgrade recommendations (#255)
- **Progress reporting**: Report progress during `--suggest-fix` upgrade simulations (#284)

### Changed
- Pre-flight validation enforces `--suggest-fix` requires `--check-cve` (#256)
- `--suggest-fix` is now configurable via config file (#282)

### Testing
- Fixture-based and empty-input tests for UpgradeAdvisor and formatters (#257)

### Documentation
- README and README-JP updated to document `--suggest-fix` flag (#258, #273)

### Dependencies
- Bumped 3 Cargo dependencies
- `actions/upload-artifact`: 6 → 7
- `actions/download-artifact`: 7 → 8

## [1.2.0] - 2026-02-19

### Added

#### License Compliance
- **`--check-license` option**: License compliance policy check to detect restricted licenses (#227)

#### Vulnerability Resolution Guide
- **Resolution Guide domain models**: `ResolutionEntry` and `IntroducedBy` domain models (#229)
- **`ResolutionAnalyzer` domain service**: Analyze dependency trees to generate resolution guidance (#230)
- **Resolution Guide application layer**: View model and builder logic for resolution guides (#231)
- **Resolution Guide formatters**: Render resolution guide in Markdown and CycloneDX output (#232)

#### CycloneDX Enhancements
- **Component group field**: Add group field to CycloneDX components (#241)
- **SPDX license ID mapping**: Map license strings to standard SPDX license identifiers (#241)
- **Package hashes**: Include package hashes from PyPI in CycloneDX output (#242)
- **`metadata.component`**: Add metadata component section to CycloneDX BOM (#242)

### Changed

#### Architecture Improvements
- **`SbomResponseBuilder` pattern**: Cleaner response construction replacing direct assembly (#68, #233)

#### Documentation
- Add `--check-license` feature documentation to README files
- Add Vulnerability Resolution Guide documentation to README files

### Dependencies
- `toml`: 0.9.11+spec-1.1.0 → 1.0.1+spec-1.1.0
- Dependencies group updates (4 packages)

## [1.1.0] - 2026-02-06

### Added

#### Config File Support
- **`--config` option**: Load settings from YAML configuration file
- **`--ignore-cve` option**: Ignore specific CVEs from vulnerability checks
- **`--init` option**: Generate config file template for quick setup
- **`--verify-links` flag**: Validate that PyPI package URLs actually exist

#### Output Enhancements
- **PyPI hyperlinks**: Package names link directly to PyPI in Markdown output
- **CVE hyperlinks**: Vulnerability IDs link to OSV/GHSA/CVE sources

#### Developer Experience
- **`/dependabot` skill**: Standardized workflow for handling Dependabot security alerts
- **`/release` skill**: Standardized release preparation workflow
- **`AGENTS.md`**: Codebase context documentation for AI-assisted development

### Fixed
- **Dependency classification**: Preserve dependency classification when root project is excluded (#213)
- **Vulnerable dependency**: Replace vulnerable `serde_yml` with `serde_yaml_ng` (#199)

### Changed

#### Architecture Improvements
- **`SbomReadModel` and `SbomReadModelBuilder`**: Cleaner formatting pipeline
- **`format_v2` method**: Replacing legacy format methods
- **`thiserror` crate**: Better error handling with derive macros
- **Semantic methods**: Added semantic methods in `VulnerabilityCheckResult`

#### Documentation
- README updates for config file, CVE ignore, and `--verify-links` features
- Japanese README kept in sync with English README

### Dependencies
- `bytes`: 1.11.0 → 1.11.1
- `thiserror`: 1.0.69 → 2.0.17
- `serde_yml` replaced with `serde_yaml_ng` (security fix)
- Other dependency group updates

## [1.0.0] - 2025-01-24

### 🎉 First Stable Release

This is the first stable release of uv-sbom, marking the tool as production-ready. All core features have been implemented and thoroughly tested (500+ tests).

### Added

#### Vulnerability Checking (OSV API Integration)
- **`--check-cve` option**: Check packages for known vulnerabilities using the [OSV.dev](https://osv.dev/) API
- **Severity threshold** (`--severity-threshold`): Filter vulnerabilities by severity level (low/medium/high/critical)
- **CVSS threshold** (`--cvss-threshold`): Filter vulnerabilities by CVSS score (0.0-10.0)
- **Exit code system**: 0 = OK, 1 = Vulnerabilities above threshold found, 3 = Application error
- **Progress indicator**: Visual progress bar during vulnerability checking
- **Warning/Info sections**: Enhanced Markdown output with threshold context

#### Performance & Reliability
- **Asynchronous processing**: Parallel license fetching from PyPI and vulnerability checking from OSV
- **License caching**: In-memory caching of PyPI license responses for repeated lookups
- **Severity parsing fallback**: Robust CVSS-to-severity mapping when API data is incomplete

#### Developer Experience
- **`--dry-run` option**: Validate configuration without generating SBOM
- **Agent Skills**: Automated workflow enforcement via `/commit`, `/pr`, `/issue`, `/implement` skills
- **Pre-commit hook**: Automatic `cargo fmt` on staged Rust files
- **Dependabot**: Automated dependency updates for Cargo and GitHub Actions

#### Documentation
- Exit codes and network requirements sections in README
- `--check-cve` documentation with OSV attribution
- Security measures documentation for exclude patterns
- Comprehensive vulnerability threshold documentation (English and Japanese)

### Changed

#### Architecture Improvements
- **CheckVulnerabilitiesUseCase**: Consolidated vulnerability checking logic in dedicated use case
- **SbomRequestBuilder pattern**: Cleaner, more intuitive API for SBOM generation
- **Async refactoring**: `GenerateSbomUseCase`, `PyPiLicenseRepository`, and `OsvClient` now async

#### CI/CD Improvements
- GitHub Actions updated: checkout v6, upload-artifact v6, download-artifact v7, cache v5, setup-python v6
- Explicit workflow permissions for security
- Documentation-only changes skip CI runs

#### Code Quality
- Removed all unused dead_code (YAGNI compliance)
- Split large methods into smaller, focused functions
- Extracted test modules for better organization

### Fixed
- Severity parsing with API fallback strategy when CVSS data is incomplete
- CI workflow permissions for artifact uploads

### Dependencies
- `toml`: 0.8.23 → 0.9.11
- `reqwest`: 0.12.28 → 0.13.1
- `indicatif`: 0.17.11 → 0.18.3

## [0.2.0] - 2025-01-06

### Added

#### CLI UX Improvements
- **Startup banner**: Colorful banner displaying version (🚀 uv-sbom v0.2.0) at the start of execution
- **Rich progress bar**: Dynamic progress bar using `indicatif` crate with spinner, percentage, and message display
- **Terminal colors**: Added `owo-colors` crate for enhanced terminal output

#### Features
- **Package exclusion**: Added `--exclude` / `-e` option to filter packages from SBOM output (#1)
  - Support for wildcard patterns (`*`) for flexible matching
  - Can specify multiple exclusion patterns
  - Maximum 64 patterns per invocation

#### Documentation
- **Status badges**: Added GitHub release, PyPI version, crates.io version, and CI status badges to README files (#15)
- **Version update checklist**: Added comprehensive checklist in `.claude/project-context.md` for future version updates

### Changed

#### Version Management
- **Dynamic version references**: Removed hardcoded versions from `src/cli.rs` - now uses `env!("CARGO_PKG_VERSION")` automatically
- **Dynamic User-Agent**: PyPI client now generates User-Agent string dynamically from package version
- **Documentation URLs**: Updated README installation instructions to use `/latest/download/` URLs for always getting the latest release
- **Tag format**: Standardized to `vX.Y.Z` format (removed deprecated `py-vX.Y.Z` format in documentation)

#### Refactoring
- **Strategy Pattern**: Applied Strategy Pattern to formatter selection for better maintainability (#9)
- **Factory Pattern**: Moved formatter and presenter creation to application layer
- **OutputFormat consolidation**: Moved OutputFormat from ports to application layer

#### CI/CD Improvements
- **Workflow consolidation**: Consolidated release and PyPI publish workflows
- **Concurrency control**: Added concurrency control to prevent duplicate workflow runs
- **Cache optimization**: Updated to cache v4 for better performance
- **All-branch CI**: Enabled CI workflow on all branches for better testing coverage

#### Documentation Updates
- **Architecture docs**: Simplified directory structure and abstracted implementation details
- **Distribution guide**: Updated with current CD practices and removed outdated version references
- **Development guide**: Added Git branch strategy documentation
- **Project context**: Removed hardcoded test counts and updated structure

### Fixed
- **README-JP.md**: Fixed typo in link syntax

## [0.1.0] - 2025-01-02

### Added

#### Core Features
- Parse `uv.lock` files to extract dependency information
- Fetch license information from PyPI with intelligent fallback and retry logic
- Generate **CycloneDX 1.6** JSON format output (standard SBOM format)
- Generate **Markdown** table format output with dependency analysis
- Dependency graph analysis (direct vs transitive dependencies)
- Progress tracking during license information retrieval
- Rate limiting for PyPI API calls (10 req/sec to prevent DoS)

#### CLI Features
- Command-line interface with intuitive options
- Multiple output formats: JSON (CycloneDX) and Markdown
- Flexible path specification (`--path` option)
- File output or stdout (`--output` option)
- Comprehensive `--help` documentation

#### Architecture & Code Quality
- **Hexagonal Architecture** (Ports & Adapters) + **Domain-Driven Design**
- Clean separation of concerns across layers (Domain, Application, Ports, Adapters)
- Generic-based dependency injection for testability
- Comprehensive test coverage (Unit, Integration, E2E)
- Zero Clippy warnings

#### Security Features
- File security validation (symlink protection, file size limits)
- TOCTOU attack mitigation for file operations
- Rate limiting to prevent DoS via unbounded API requests
- Input validation at domain boundaries
- Secure error handling (no sensitive information leakage)

#### Developer Experience
- Detailed error messages with actionable suggestions
- Robust error recovery (continues on license fetch failures)
- Progress reporting for long-running operations
- Clean, documented code with comprehensive examples

### Documentation
- Comprehensive README with usage examples and troubleshooting
- ARCHITECTURE.md explaining hexagonal architecture implementation
- DEVELOPMENT.md for contributors
- Claude Code integration files (`.claude/` directory)
- Inline code documentation for all public APIs
