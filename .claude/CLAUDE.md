# Project Instructions

> **Charter (what this file owns)**: architecture (`## Architecture Overview`), skill
> routing (`## Skill Invocation Rules` — the authoritative skill-routing table),
> the Issue-First rule, and the dead-code policy. Every other cross-file convention is
> owned by a file under `.claude/conventions/`. The index of those files, how
> ownership works, and the Convention Ownership Check are in
> `.claude/conventions/README.md`. `.claude/instructions.md` is a quick-reference/FAQ
> layer that links here rather than restating.
>
> **Size ceiling**: this file is loaded into every turn, so it stays under 40,000
> bytes — enforced by `scripts/check-claude-conventions.sh` (#1326, parent #1288).
> Detailed architecture data lives in `.claude/architecture-types.md`, read on
> demand; this file keeps only compact summaries and links. An addition here needs
> an offsetting extraction or a link instead of restated detail.

## Issue-First Rule

**Before making any file change — code, configuration, skill, or documentation —
always create a GitHub Issue first by invoking the `/issue` skill.**

This rule applies to ALL file changes, including cases not listed in the Skill
Invocation Rules table below. No file should be created or modified without a
backing Issue.

### Exemptions (no Issue required)

- Fixing a typo or formatting error explicitly requested inline by the user
- Updating the architecture records after an implementation — detailed rows in
  `.claude/architecture-types.md`, one-line rows in this file's `### Key Types`
  and `### Module Structure` tables (covered by the `/implement` skill's Step 7)
- Invoking `/issue` itself — creating a GitHub Issue is not a file change;
  `/issue` IS the Issue-First gate, so it has no prior Issue of its own to
  wait on (applies equally to `/code-review` Step 3.5 and `/implement`
  Step 3.6, both of which invoke `/issue` on the project's behalf)

### Why This Rule Exists

Without this rule, Claude may treat unlisted operations (e.g., creating a new skill
file, adding a config entry) as exempt from the issue-first workflow and proceed
directly to file changes. A backing Issue ensures every change is intentional,
reviewable, and traceable.

### Recent Incidents

- **2026-03-29 (#382)**: A skill file was created without a backing Issue
  because the operation was unlisted; the rule above now applies to ALL file
  changes, listed or not.

---

## Skill Invocation Rules

When the user requests any of the following operations, ALWAYS invoke the corresponding skill defined in `.claude/skills/` directory. Never execute these operations directly without following the skill procedures.

| User Request | Skill to Invoke | Key Requirements |
|--------------|-----------------|------------------|
| Commit changes | /commit | Branch guard, secrets check, English message (fmt/clippy via `.githooks/`) |
| Create PR | /pr | Run pre-flight checks, English title/body |
| Push to remote | /pre-push | Run all validations before push |
| Create Issue | /issue | English title/body, proper template |
| Implement Issue | /implement | Full workflow from branch to PR |
| Dependabot Alert | /dependabot | Use CVE/GHSA ID (never alert number), `security` label |
| Prepare Release | /release | Version bump, CHANGELOG update, PR to `develop` (then develop→main manually) |
| Sync CLI options to config | /sync-config | Audit `ConfigFile`, `MergedConfig`, `CONFIG_TEMPLATE` for gaps |
| Split Issue into subtasks | /split | Confirm decomposition before creating Issues; all Issues in English |
| Propose or evaluate a feature idea | /ideate | Run triage, competitive analysis, draft Issue |
| Review code quality before commit | /code-review | Spawn Reviewer Agent; do not recheck CI concerns (fmt/clippy) |

### Why This Rule Exists

Skills contain mandatory pre-flight checks and language requirements that prevent:
- CI failures from formatting issues (`cargo fmt --all -- --check`)
- Clippy warnings causing CI failures (`-D warnings` flag)
- Language inconsistencies in GitHub artifacts (all must be in English)
- Missing code quality validations
- Direct commits to protected branches (`main`, `develop`)

### Recent Incidents

Each lesson below now lives in the named skill step or convention; the entries
are kept as pointers, not restatements.

- **PR #121 / Issue #59**: Japanese PR text and clippy without `-D warnings`
  failed CI — see "Why This Rule Exists" / "Enforcement" in this section and
  `.claude/conventions/ci-checks.md`.
- **2026-04-18 (#491)**: A release promoted an empty `[Unreleased]`; gated by
  `/release` Step 3.6 and `/pr` Step 4.5.
- **2026-05-09 (#511)**: A CLI flag shipped without docs/examples; gated by
  `/implement` Step 4.3 (#568) and `/pr` Step 4.6 (#569).
- **2026-07-08 (#669)**: A flag's example output was hand-fabricated with no
  triggering example data; `/implement` Step 4.3.D and `/pr` Step 4.6.D
  (#1334) now require running the flag for real, non-empty output.
- **2026-09-19 (#797)**: Review findings were reported in prose but never
  tracked; gated by `/code-review` Step 3.5 and `/implement` Step 3.6
  Follow-up Issue Gates.
- **2026-09-27 (#867)**: `/split` subtasks omitted shared carry-over items;
  gated by `/split` Step 2 Shared-Dependency Convergence Check and Step 4.
- **2026-10-10 (#918)**: A convention was restated in three skills instead of
  owned once; `.claude/conventions/README.md` owns the definition and the
  Convention Ownership Check run by `/issue`, `/split`, `/implement`, and
  `/code-review`.
- **2026-10-11 (#917)**: A split feature shipped with no CHANGELOG entry;
  `.claude/conventions/changelog.md` owns per-feature ownership, applied by
  `/split`, `/implement` Step 4.4, `/pr` Step 4.5, and `/release` Step 3.6.

### Enforcement

When a user requests any operation listed above (even in Japanese), Claude MUST:

1. Recognize the operation type
2. Invoke the corresponding skill
3. Follow ALL steps defined in the skill, including pre-flight checks
4. Ensure all outputs (commits, PRs, Issues) are in English

## Feature Discussions

When the user proposes, discusses, or asks Claude to evaluate a new feature idea,
Claude MUST follow this process before responding with implementation suggestions.

### Step 0: Check current implementation state (MANDATORY — run before Step 1)

Before proposing or evaluating any feature, read these two files to build an exhaustive
list of already-implemented capabilities:

1. `src/cli/mod.rs` — all current CLI flags (e.g., `--severity-threshold`, `--license-allow`)
2. `src/config.rs` — all current config keys (e.g., `severity_threshold`, `license_policy`)

For each feature idea (your own or the user's), check whether it is already covered by an
existing CLI flag or config key. If it is, do NOT propose it as a new feature — instead,
state explicitly: "This is already implemented as `--flag-name` / config key `key_name`."

### Step 1: Read vision and triage files (MANDATORY)

Before responding to any feature proposal, read these two files:

1. `.claude/product-vision.md` — understand the product identity and design philosophy
2. `.claude/feature-triage.md` — apply the 4-step triage checklist

### Step 2: Run triage

Apply the checklist in `.claude/feature-triage.md` to the proposed feature.
Produce a triage result in the format defined in that file.

### Step 3: Respond with triage result

Structure your response as:

1. **Triage result** (from Step 2) — clearly state PASS/STOP/priority
2. **Recommendation** — one of:
   - "This fits the vision. Recommend creating an Issue." → invoke /ideate or /issue
   - "This is on the anti-roadmap. Here's why: [reason]."
   - "This is out of scope. A better tool for this is: [tool]."
   - "This needs more information: [specific question]."
3. **If PASS**: suggest next action (run /ideate skill to draft Issue, or /issue directly)

### When this process applies

Trigger this process when the user says anything like:
- "I want to add [feature]"
- "What if we supported [X]?"
- "Can uv-sbom do [Y]?"
- "Let's implement [Z]"
- "Feature idea: ..."

### Skill for feature ideation

If a feature passes triage and the user wants to proceed to Issue creation,
invoke the `/ideate` skill or `/issue` skill directly.

| Operation | Skill | When |
|-----------|-------|------|
| Evaluate feature idea | (manual triage, see above) | Before any Issue |
| Draft Issue from approved idea | /ideate | Feature passed triage |
| Create Issue directly | /issue | Feature already approved by user |

## Agent Invocation Rules

Role-based agents in `.claude/agents/` provide specialized perspectives for open-ended analysis tasks. Invoke the appropriate agent when you need domain expertise beyond what skills and context files provide.

| Situation | Agent to Invoke | File |
|-----------|----------------|------|
| Evaluating a feature proposal | PdM | `.claude/agents/pdm.md` |
| Reviewing code structure or module placement | Architect | `.claude/agents/architect.md` |
| Security review of new CVE/network code | Security Expert | `.claude/agents/security.md` |
| Reviewing English README or documentation (`README.md`, `docs/*.md`) | DevRel | `.claude/agents/devrel.md` |
| Reviewing `src/i18n/`, `README-JP.md`, or `docs/ja/*.md` | i18n Specialist | `.claude/agents/i18n.md` |
| Reviewing test coverage for a new feature | QA Engineer | `.claude/agents/qa.md` |
| Checking release readiness before `/release` | Release Manager | `.claude/agents/release.md` |
| Planning decomposition of a large Issue before `/split` | PM | `.claude/agents/pm.md` |

### Agents vs Skills

- **Skills** = procedural workflows ("what steps to take") — e.g., `/commit`, `/release`
- **Agents** = domain perspectives ("what lens to apply") — e.g., PdM, Architect

Agents complement skills: the Release Manager agent judges readiness; the `/release` skill executes the mechanics.

---

## README Update Checklist

README.md and README-JP.md are **landing pages** (~250 lines). Detailed
documentation lives in `docs/`. New CLI flags and features add their detailed
content to the appropriate `docs/` file — never to README.md directly.

Full routing table, landing-page rules, and the update checklist are owned by
`.claude/conventions/docs-structure.md` → "Routing Table" and "Update Checklist".

## Architecture Overview

### Design Pattern
Hexagonal Architecture (Ports & Adapters) with Domain-Driven Design principles.

### Module Structure

| Path | Responsibility |
|------|----------------|
| `src/cli/` | CLI entrypoint, argument parsing, config resolution; `entrypoint.rs` (#1375, parent #1357) holds all orchestration functions formerly in `main.rs` (`run_cli`, `run`, `run_workspace`, `run_diff`, `run_incident`, `run_workspace_incident`, `build_use_case`, etc.) — `main.rs` is a thin 10-line wrapper that calls `run_cli()`; `startup_warnings.rs` (#1389) holds `print_startup_warnings`, `warn_if_format_defaulted`, `warn_if_no_license_policy` and their predicates — startup-time CLI warnings extracted from `entrypoint.rs` and `runner.rs`; `export_vex.rs` (#1412, parent #1247) runs `--export-vex` mode (VEX from suppressions, no dependency scan); `locale.rs` (#1235, parent #1190) detects the `--help` language before clap runs (raw `--lang` > `LC_MESSAGES` > `LANG` > `en`) — the only env read in the CLI, and a presentation concern, not a config-resolution layer; `run_cli` passes that locale to `cli::try_parse_args_from` → `build_command` (#1236), and it affects `--help` only — report output keeps `resolve_lang` (CLI > config > default) |
| `src/cli/config_resolver/` | Merges CLI args / config file into `MergedConfig` (no environment-variable layer — `uv-sbom` reads no environment variables during config resolution); split into `mod.rs` (struct + orchestrator only) since #788, `loader.rs` (config file I/O), `list_merge.rs` (generic list-merge helpers), `field_resolvers.rs` (the eight simple per-field resolvers + `DEFAULT_ABANDONED_THRESHOLD_DAYS`, extracted from `mod.rs` in #789), `license_policy_resolver.rs` (`resolve_unknown_license_handling`, `resolve_license_policy`, extracted from `mod.rs` in #790); `MergedConfig`, `merge_config`, `load_config`, and `resolve_lang` are the only items visible outside the module; `resolve_lang` is `pub` (elevated from `pub(crate)` in #1374 when `cli` moved to `lib.rs`; not on `MergedConfig`) because `lang` is a presentation concern resolved in `entrypoint.rs` after config load (#1188) |
| `src/application/` | Use cases, DTOs, read models |
| `src/sbom_generation/` | Pure domain logic (no I/O dependencies) |
| `src/application/ports/` | Application-owned output port traits whose signatures reference application-layer types (e.g. `SbomFormatter` takes `SbomReadModel`); moved from `src/ports/outbound/` in #1150 to fix a ports→application dependency |
| `src/ports/` | Trait definitions for infrastructure (inbound/outbound) |
| `src/ports/inbound/` | Inbound port traits (e.g. use case interfaces) |
| `src/ports/outbound/` | Outbound port traits (e.g. repository, network interfaces) |
| `src/adapters/inbound/` | Inbound adapter implementations |
| `src/adapters/outbound/factories/` | Formatter and presenter factories (construct concrete outbound adapters from application configuration); moved from `src/application/factories/` in #1151 to fix application→adapters layer violations |
| `src/adapters/outbound/network/` | PyPI and OSV HTTP clients |
| `src/adapters/outbound/formatters/` | CycloneDX, Markdown, Diff (Markdown/JSON), Incident (Markdown/JSON), SARIF, and VEX (CycloneDX JSON) output formatters; `sarif_formatter/` (#1313, parent #1253) maps findings (vulnerabilities, license, yanked, abandoned, Python compatibility, non-PyPI; per-type modules added in #1314) to SARIF 2.1.0 results and is not selectable with `--format` until #1315; `vex_formatter.rs` (#1411, parent #1247) serializes `VexDocument` into CycloneDX 1.7 VEX JSON (standalone, not behind `SbomFormatter`); `advisory_url.rs` maps an advisory ID to its web page for the Markdown and SARIF formatters |
| `src/adapters/outbound/filesystem/` | File read/write adapters |
| `src/adapters/outbound/uv/` | uv.lock file parsing |
| `src/adapters/outbound/console/` | Console/progress reporter adapter |
| `src/shared/` | Common error types and utilities |
| `src/config.rs` | `ConfigFile` struct (deserialized from TOML config) |
| `src/i18n/` | Locale and message catalog, split by locale since #1054: `mod.rs` (`Locale`, `Messages`, `for_locale`/`format`, cross-locale placeholder-parity tests), `en.rs` (`EN_MESSAGES` + EN-only tests), `ja.rs` (`JA_MESSAGES` + JA-only tests); `help/` (`HelpMessages`, #1234, parent #1190) is a separate table of `--help` strings (one per `Args` option + `about` + section headings + the built-in `-h, --help` / `-V, --version` descriptions, which `build_command` adds as explicit args since #1259 because clap's auto-generated flags cannot be changed with `mut_arg`) with `HelpMessages::for_locale`, its tables in `help/en.rs` / `help/ja.rs` and its EN/JA parity tests in `help/mod.rs`; two long-help-only notes (`explain_note`, `show_dependency_tree_note`, #1236) are appended by `--help` but not `-h`; `cli::build_command` (#1236) injects every string into the derived `Args` command at runtime (`Args` has no `///` help doc comments), and the rendered English `-h` / `--help` is pinned byte-for-byte by `tests/fixtures/help/`; `JA_HELP_MESSAGES` (#1237) holds the Japanese strings (the Japanese `-h` / `--help` is checked by substring tests, not a fixture); where a new option's help string goes is owned by `.claude/conventions/i18n.md` → "`--help` strings" |

### Key Types

Compact summary only. Full role descriptions live in
`.claude/architecture-types.md` — read it on demand when a type's detailed
role, wiring, or history matters.

| Type | Location | Role |
|------|----------|------|
| `MergedConfig` | `src/cli/config_resolver/mod.rs` | Final resolved config (CLI > config file > default) |
| `ConfigFile` | `src/config.rs` | Raw deserialized config file struct |
| `SbomRequest` / `SbomResponse` | `src/application/dto/` | Input/output for the main use case |
| `CheckResults` | `src/application/dto/check_results.rs` | Parameter-object DTO bundling optional check/report results |
| `RequiredPorts<LR, PCR, LREPO, PR>` | `src/application/use_cases/generate_sbom/mod.rs` | Bundles the four always-required port implementations |
| `OptionalPorts<VREPO, MREPO, PCREPO, USIM, EREPO, YREPO, RREPO>` | `src/application/use_cases/generate_sbom/mod.rs` | Bundles the seven optional port implementations |
| `GenerateSbomUseCase<LR,PCR,LREPO,PR,VREPO,MREPO,PCREPO=(),USIM=()>` | `src/application/use_cases/generate_sbom/` | Orchestrates SBOM generation |
| `CheckAbandonedPackagesUseCase` | `src/application/use_cases/check_abandoned_packages.rs` | Fetches PyPI maintenance info for all packages (soft-fail per package) |
| `DiffRequest` | `src/application/dto/diff_request.rs` | Input DTO for the diff use case |
| `DiffResult` | `src/application/dto/diff_result.rs` | Output of `GenerateDiffUseCase::execute` |
| `GenerateDiffUseCase<LR,DLR,VR>` | `src/application/use_cases/generate_diff.rs` | Orchestrates dependency diff |
| `CveDeltaView` / `CveDeltaEntry` | `src/application/read_models/cve_delta_view.rs` | Read model for CVE exposure diff between two lock file snapshots |
| `Package` | `src/sbom_generation/domain/` | Core domain model for a dependency |
| `CveIgnoreRule` | `src/sbom_generation/domain/cve_ignore_rule.rs` | Domain value object for one `--ignore-cve` / `ignore_cves` entry |
| `EnrichedPackage` | `src/sbom_generation/domain/enriched_package.rs` | Value object pairing a `Package` with license/description/sha256 metadata |
| `UvLockSimulator` / `SimulationResult` / `TargetedSimulationOutcome` | `src/sbom_generation/domain/uv_lock_simulator.rs` | Domain-owned port for simulating `uv lock --upgrade-package` |
| `SimulateUpgradesUseCase<'a, S: UvLockSimulator>` | `src/application/use_cases/simulate_upgrades.rs` | Deduplicates direct dependencies across resolution entries |
| `GroupReachabilityAnalyzer` | `src/sbom_generation/domain/services/group_reachability_analyzer.rs` | Pure domain service for BFS-based group reachability traversal |
| `GroupRoots` | `src/ports/outbound/lockfile_reader.rs` | Type alias mapping dependency group name → root package names |
| `GenerationContext` | `src/application/read_models/sbom_read_model.rs` | Read model carrying SBOM generation provenance (git commit, lockfile SHA-256, uv version); emitted as CycloneDX `metadata.properties` (#1404, parent #1248) |
| `MinimumElementsProfile` / `RequiredField` | `src/sbom_generation/domain/minimum_elements_profile.rs` | Domain enum (Cisa2026/Bsi/Cra) with per-profile required SBOM field sets for regulatory compliance validation (#1405, parent #1248) |
| `FieldStatus` / `MinimumElementsFieldEntry` / `MinimumElementsReport` | `src/application/read_models/minimum_elements_report.rs` | Read model for minimum-elements validation; per-field Present/Partial/Missing status (#1406, parent #1248) |
| `check_minimum_elements` | `src/application/use_cases/check_minimum_elements.rs` | Pure function validating `SbomReadModel` against a `MinimumElementsProfile` (#1406, parent #1248) |
| `NonPyPiPackageView` / `NonPyPiPackagesReport` | `src/application/read_models/non_pypi_package.rs` | Read model for packages sourced from non-PyPI origins |
| `PythonIncompatibilityView` / `PythonCompatibilityReport` | `src/application/read_models/python_compatibility.rs` | Read model for packages incompatible with a target Python version |
| `CheckPythonCompatibilityUseCase` | `src/application/use_cases/check_python_compatibility.rs` | Fetches `requires_python` for all packages concurrently |
| `PythonCompatibilityChecker` | `src/sbom_generation/domain/services/python_compatibility_checker.rs` | Stateless domain service evaluating PEP 440 `Requires-Python` constraints |
| `ProgressBarHandle` | `src/application/use_cases/progress_bar.rs` | Shared indicatif progress-bar helper |
| `VersionJumpMagnitude` / `classify` / `VersionJumpView` / `version_jump_label` | `src/sbom_generation/domain/services/version_jump_classifier.rs`, `src/application/read_models/version_jump_view.rs`, `src/adapters/outbound/formatters/version_jump_label.rs` | Version jump labels (parent #1191) |
| `VexAnalysisState` / `VexJustification` / `VexAnalysis` / `map_reason` | `src/sbom_generation/domain/services/vex_justification_mapper.rs` | Domain mapping of a suppression reason to a VEX analysis (#1409, parent #1247) |
| `VexStatement` / `VexDocument` / `VexStatementSource` | `src/application/read_models/vex.rs` | Read model for VEX document generation (#1410, parent #1247) |
| `GenerateVexUseCase` / `VexInput` | `src/application/use_cases/generate_vex.rs` | Collects ignore_cves and baseline suppressions into a `VexDocument` (#1410, parent #1247) |
| `VexFormatter` | `src/adapters/outbound/formatters/vex_formatter.rs` | Serializes `VexDocument` into CycloneDX 1.7 VEX JSON (#1411, parent #1247) |
| `ExplainView` | `src/application/read_models/explain_view.rs` | Read model for the `--explain <PACKAGE>` dependency-path query |
| `DependencyTreeBuilder` / `TreeNode` | `src/sbom_generation/domain/services/dependency_tree_builder.rs` | Pure domain service building a depth-limited, cycle-safe dependency tree |
| `DependencyTreeView` / `DependencyTreeNodeView` | `src/application/read_models/dependency_tree_view.rs` | Read model for the `--show-dependency-tree` visualization |
| `MemberFindings` / `EnabledChecks` | `src/cli/workspace_summary.rs` | CLI-presentation-layer types for `--workspace` mode's aggregate summary |
| `Advisory` / `AffectedPackage` / `AffectedRange` / `ReleaseStatus` / `IncidentVerdict` | `src/sbom_generation/domain/advisory.rs` | Pure domain model for a single OSV advisory used by `--incident` mode |
| `IncidentTarget` / `ManualAffectedSpec` / `ManualSpecError` | `src/sbom_generation/domain/incident_target.rs` | What `--incident` evaluates: an advisory ID or a user-supplied range |
| `AdvisoryRangeMatcher` / `AdvisoryMatch` | `src/sbom_generation/domain/services/advisory_range_matcher.rs` | Stateless domain service matching advisories against version ranges |
| `AdvisoryRepository` | `src/ports/outbound/advisory_repository.rs` | Outbound port fetching one advisory by ID for `--incident` mode |
| `ReleaseRepository` / `PyPiReleaseClient` | `src/ports/outbound/release_repository.rs`, `src/adapters/outbound/network/pypi_release_client.rs` | Per-version PyPI release status → domain `ReleaseStatus` |
| `RespondToIncidentUseCase<LR,PCR,AR,RR,USIM>` / `IncidentRequest` / `WorkspaceIncidentRequest` / `IncidentError` | `src/application/use_cases/respond_to_incident/` (`mod.rs` struct + `execute` + advisory resolution, `evaluation.rs` per-package evaluation and caches, `workspace.rs` `execute_workspace`; split in #969), `src/application/dto/incident_request.rs` | Orchestrates `--incident` mode |
| `IncidentReport` / `IncidentFinding` / `IncidentVerdictView` / `ReleaseStatusView` / `IncidentGuidance` / `WorkspaceIncidentReport` / `MemberIncidentResult` | `src/application/read_models/incident_report.rs` | Read model for `--incident` |
| `IncidentMarkdownFormatter` / `IncidentJsonFormatter` | `src/adapters/outbound/formatters/incident_markdown_formatter/` (`mod.rs`, `workspace.rs` since #969), `incident_json_formatter.rs` | Standalone formatters for `IncidentReport` |
| `incident_exit_code` / `resolve_incident_format` / `parse_incident_target` / `ExitCode::AffectedNoReleasedFix` | `src/cli/incident.rs`, `src/shared/error.rs` | CLI-layer pure helpers for `--incident` |
| `Severity::Unknown` / `scan_exit_code` | `src/sbom_generation/domain/vulnerability.rs`, `src/cli/exit_code.rs` | Keeps a vulnerability whose OSV details could not be fetched |
| `resolve_exclude_groups` | `src/cli/exclude_groups.rs` | CLI-layer resolution of the groups to exclude |
| `project_scope` helpers | `src/application/use_cases/project_scope.rs` | `pub(crate)` scope helpers shared by the generate and incident use cases |
| `ProjectConfigError` | `src/ports/outbound/project_config_reader.rs` | Typed port-level error returned by `ProjectConfigReader` implementations |
| `ConfigError` | `src/config.rs` | Typed error replacing `config.rs`'s former `anyhow` calls |

### Important Invariants

- **Config resolution order**: CLI args > config file > defaults. There is no
  environment-variable layer — `uv-sbom` reads no environment variables during config
  resolution (clap's `env` feature is not enabled in `Cargo.toml`, and no `#[arg(env = ...)]`
  attributes exist anywhere in `src/cli/`). `Args.format` is `Option<OutputFormat>` with no
  clap default (#968), so an explicit `--format json` beats a config `format`; the `json`
  default is applied in `resolve_format`. This order is enforced in
  `config_resolver/mod.rs` and must not be changed without updating tests.
- **Domain layer has no I/O**: the cross-layer import rules are enforced by `tests/architecture.rs`
  (archaven, run by `cargo test`), which holds the layer rule table and the allowlisted existing
  violations (`ARCH-EXCEPTION(#N)`); in particular, `src/sbom_generation/` must never import from
  `adapters` or `ports`.
  `UpgradeAdvisor` was historically the one exception — it consumed `UvLockSimulator` as a generic
  bound and awaited it directly — but as of #716 it is a pure, synchronous comparator like every
  other domain service; the simulation-running loop now lives in `SimulateUpgradesUseCase`
  (application layer). `UvLockSimulator` itself still lives in `src/sbom_generation/domain/` rather
  than `src/ports/outbound/` (#703), but that placement is no longer load-bearing for this invariant
  — see the doc comment on `sbom_generation::domain::uv_lock_simulator` for the current rationale.
- **No supported library API**: uv-sbom ships only as a CLI (`cargo install` and the PyPI
  wrapper). The `uv_sbom` library target (`src/lib.rs`) is internal and test-only: it exists
  so the integration tests in `tests/` can reach internal modules, it has no stability
  guarantee, and it has no downstream Rust consumers. Moving, renaming, or removing a `pub`
  item needs no compatibility re-export, deprecated alias, or "keep the old path" shim —
  update `src/lib.rs` (including `prelude`) and `tests/` in the same change. Such a change is
  an internal refactor for CHANGELOG purposes (`.claude/conventions/changelog.md` → "What
  Needs an Entry"). No design rationale, plan, or review finding may rely on preserving a
  library API or library contract for downstream Rust users (decided while planning #1147;
  recorded by #1152).
- **All GitHub artifacts (commits, PRs, Issues) must be in English** — enforced by skills in `.claude/skills/`.

### Error Message Localization Policy

Owned by `.claude/conventions/error-localization.md` — which layers' error text
`--lang ja` localizes, why domain/adapter/`shared::error` payloads stay English,
and the invariant that error text is stringified only in the CLI layer.

### Files NOT to touch unless their issue explicitly targets them

- `src/adapters/outbound/network/` — HTTP client internals (unrelated to most refactors)
- `src/i18n/` — Locale catalogs (separate concern)

## Dead Code Policy

### Prohibition: Speculative `#[allow(dead_code)]`

Never add `#[allow(dead_code)]` to silence the dead_code lint speculatively.
Examples of prohibited patterns:

```rust
// ❌ PROHIBITED — "Reserved for future issue" pattern
#[allow(dead_code)]  // Reserved for Issue #N
pub fn compute_something(&self) -> Result<Output> { ... }

// ❌ PROHIBITED — stub field without current consumer
#[allow(dead_code)]  // Will be used in Issue #M
pub current_version: String,
```

**Why**: These stubs accumulate silently, become technical debt, and require
large-scale cleanup (e.g., PR #488: 388 lines deleted across 26 files).
Bulk removal is error-prone when multiple structs share field names.

### Acceptable Use Cases

`#[allow(dead_code)]` is allowed ONLY for:

| Use Case | Required Format |
|----------|-----------------|
| serde wire-format fields that are deserialized but not yet processed in Rust | `#[allow(dead_code)] pub experimental_flag: Option<bool>` on a `#[derive(Deserialize)]` struct |
| `#[cfg(test)]`-bounded test helpers defined in a test module | Inside `#[cfg(test)] mod tests { ... }` only |
| Foundational type/function in a sequential PR split whose consumer is a concrete tracked issue, not yet reachable from the binary | Must use the standardized format: `#[allow(dead_code)] // WIRE(#N): remove when <description>`. The attribute MUST be removed in Issue #N via the Step 4.0 cleanup gate. |

In all cases, add a comment explaining WHY the field is intentionally unused in
production code. For the WIRE case, the consuming issue number (#N) MUST exist as
an open GitHub Issue, and the description after the colon MUST state the removal
condition clearly.

### YAGNI Workflow

If you identify that a future issue will need a field/method that doesn't exist yet:

1. **Do NOT add the stub field.** The future issue will introduce it when needed.
2. **Note the need** in the current Issue or PR description.
3. **Open a new Issue** describing what needs to be added and why.
4. Close the current PR without the stub. The future issue owns its own implementation.

### Clippy Requirement

CI and all local checks MUST use `cargo clippy --all-targets --all-features -- -D warnings`
— `--lib` alone misses dead code visible only from binary and integration-test
targets. The canonical command block, and why each flag is required, lives in
`.claude/conventions/ci-checks.md`; it is enforced by `.githooks/pre-push` and
`.github/workflows/ci.yml`, and mirrored by `/pr`'s pre-flight. Do not weaken this to
`--lib` only.

### Re-exports and `#[allow(unused_imports)]`

When a type is re-exported with `pub use`, follow these rules:

1. **Production code imports through the re-export.** If `mod.rs` has
   `pub use sub_module::MyType`, other production modules import
   `use parent::MyType`, not `use parent::sub_module::MyType`.
2. **A type used only by tests is not re-exported.** Tests use the full
   module path (`use crate::some::sub_module::TestOnlyType`).
3. **`#[allow(unused_imports)]` is never added to a re-export.** If the
   `unused_imports` lint fires on a `pub use`, fix the imports in production
   code to route through the re-export, or delete the re-export if nothing
   needs it.

**Why**: This project has both a library and a binary target. `src/main.rs`
declares its own module tree, so `cargo clippy --all-targets` compiles each
module separately for each target. A `pub use` that is consumed only via the
full module path (or only by tests) triggers `unused_imports` in the binary
build. Adding `#[allow(unused_imports)]` silences the lint, but then the lint
can no longer report when the re-export truly becomes unused — the same
problem the speculative `#[allow(dead_code)]` ban prevents. In
`src/application/read_models/mod.rs`, roughly half of the 15 such attributes
silence nothing, misleading readers into thinking the re-exports are unused.

### Recent Incidents

- **2026-05-24 (#598)**: Foundational read-model types carried a free-form
  `#[allow(dead_code)]` comment, so removal was unenforced; fixed by #604
  with the WIRE convention above and the `/implement` Step 4.0 cleanup gate.
- **2026-12 (#1273)**: `VersionJumpView` re-export in
  `src/application/read_models/mod.rs` was added with
  `#[allow(unused_imports)]` by imitation; fixed in PR #1273 review by
  routing production imports through the re-export and dropping the attribute.
