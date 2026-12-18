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

- **2026-03-29**: Claude attempted to create `.claude/skills/split/SKILL.md` directly
  without creating a GitHub Issue first, because "creating a skill file" was not
  explicitly listed in the Skill Invocation Rules table. Fixed by Issue #382.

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

- **PR #121**: Created in Japanese, `cargo fmt --all -- --check` failed in CI
- **Issue #59**: `cargo clippy` was run without `-D warnings`, causing CI failure after push
- **2026-04-18**: v2.2.0 release promoted an empty `[Unreleased]` section. Features added in PRs #441–#483 were never recorded in CHANGELOG. Fixed by Issue #491 (added gate in `/release` Step 3.6 and `/pr` Step 4.5).
- **2026-05-09 (Issue #511)**: `--check-abandoned` CLI flag was added without updating README.md, README-JP.md, `examples/sample-project/config/uv-sbom.config.yml`, or any example project README. Root cause: `/implement` Step 4 said "update docs as needed" without a concrete gate; `/pr` had no documentation backstop. Fixed by Issue #568 (`/implement` Step 4.3 CLI Flag Documentation Gate) and Issue #569 (`/pr` Step 4.6 CLI Flag Documentation Backstop).
- **2026-07-08 (Issue #669)**: The `--check-non-pypi` flag (Issue #627) satisfied `/implement` Step 4.3.D with a README paragraph and a hand-fabricated example-output block, but no shipped example project's `uv.lock` contains a non-PyPI source, so running the flag against any example produces empty output. Root cause: Step 4.3.D only required a README *mention*, not *proof* of non-empty output. Fixed by Issue #669 (Step 4.3.D now requires actually running the flag against example data and producing real, non-empty output; a missing trigger is a blocker, not a gap). Note: `/pr` Step 4.6.D has the same weakness and should be hardened in a follow-up Issue.
- **2026-09-19**: During #790's implementation, a `/code-review` 🟡 finding on an
  untouched file (`loader.rs` i18n bypass) and an Architect-flagged, user-confirmed
  documentation fix (CLAUDE.md's false env-var precedence claim) were both reported
  in prose but never turned into tracked Issues — a human had to ask before Issues
  #795/#796 were created. Fixed by Issue #797 (`/code-review` Step 3.5 and
  `/implement` Step 3.6 Follow-up Issue Gates).
- **2026-09-27 (Issue #867)**: `/split`'s decomposition of #853 into subtasks
  #858–#862 (each migrating a network client onto the new shared
  `src/shared/response_size_guard.rs`) recurringly omitted that module's `//!`
  adoption-list doc comment and the parent CHANGELOG entry from every subtask's
  `Files to Update/Create` — the gap was independently rediscovered by the
  Architect Agent in #859, #860, and #861 in turn. Fixed by Issue #867 (`/split`
  Step 2 Shared-Dependency Convergence Check, surfaced in the user-facing proposal,
  plus a Step 4 carry-over backstop).
- **2026-10-10 (Issue #918)**: Both drafts of #917 wrote the same CHANGELOG-ownership
  rule into `/split`, `/implement`, and `/pr`, instead of giving it one owner under
  `.claude/conventions/`. This repeated the #838/#843/#846/#849 and #867 pattern, and
  it happened with #849's "one owner, link to it" charter note already in place.
  Root cause: the principle was a passive note, with no mechanical definition of
  "convention" and no workflow step that applied it. Fixed by Issue #918:
  `.claude/conventions/README.md` owns the definition and the Convention Ownership
  Check, which `/issue` Step 3.5, `/split` Step 2, `/implement` Step 3.5 (Architect),
  and `/code-review` criterion 3 run.
- **2026-10-11 (Issue #917)**: The whole `--check-exploitability` feature (#812)
  shipped across eight PRs (#881–#892) with no CHANGELOG entry, and the gap was caught
  only by a manual audit during v3.2.0 prep (#915). Root cause had three parts: no
  step owned the entry for a split feature, the PRs came from cloud sessions that
  skipped `/pr` Step 4.5, and `/release` Step 3.6 had no mechanical audit. Fixed by
  Issue #917: `.claude/conventions/changelog.md` owns per-feature ownership, which
  `/split` Step 2/4, `/implement` Step 4.4, and `/pr` Step 4.5 apply, and `/release`
  Step 3.6 gained a merged-PR audit.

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
| `src/cli/` | CLI entrypoint, argument parsing, config resolution; `locale.rs` (#1235, parent #1190) detects the `--help` language before clap runs (raw `--lang` > `LC_MESSAGES` > `LANG` > `en`) — the only env read in the CLI, and a presentation concern, not a config-resolution layer; `main` passes that locale to `cli::try_parse_args_from` → `build_command` (#1236), and it affects `--help` only — report output keeps `resolve_lang` (CLI > config > default) |
| `src/cli/config_resolver/` | Merges CLI args / config file into `MergedConfig` (no environment-variable layer — `uv-sbom` reads no environment variables during config resolution); split into `mod.rs` (struct + orchestrator only) since #788, `loader.rs` (config file I/O), `list_merge.rs` (generic list-merge helpers), `field_resolvers.rs` (the eight simple per-field resolvers + `DEFAULT_ABANDONED_THRESHOLD_DAYS`, extracted from `mod.rs` in #789), `license_policy_resolver.rs` (`resolve_unknown_license_handling`, `resolve_license_policy`, extracted from `mod.rs` in #790); `MergedConfig`, `merge_config`, `load_config`, and `resolve_lang` are the only items visible outside the module; `resolve_lang` is `pub(crate)` (not on `MergedConfig`) because `lang` is a presentation concern resolved in `main.rs` after config load (#1188) |
| `src/application/` | Use cases, DTOs, read models |
| `src/sbom_generation/` | Pure domain logic (no I/O dependencies) |
| `src/application/ports/` | Application-owned output port traits whose signatures reference application-layer types (e.g. `SbomFormatter` takes `SbomReadModel`); moved from `src/ports/outbound/` in #1150 to fix a ports→application dependency |
| `src/ports/` | Trait definitions for infrastructure (inbound/outbound) |
| `src/ports/inbound/` | Inbound port traits (e.g. use case interfaces) |
| `src/ports/outbound/` | Outbound port traits (e.g. repository, network interfaces) |
| `src/adapters/inbound/` | Inbound adapter implementations |
| `src/adapters/outbound/factories/` | Formatter and presenter factories (construct concrete outbound adapters from application configuration); moved from `src/application/factories/` in #1151 to fix application→adapters layer violations |
| `src/adapters/outbound/network/` | PyPI and OSV HTTP clients |
| `src/adapters/outbound/formatters/` | CycloneDX, Markdown, Diff (Markdown/JSON), Incident (Markdown/JSON), and SARIF output formatters; `sarif_formatter/` (#1313, parent #1253) maps findings (vulnerabilities, license, yanked, abandoned, Python compatibility, non-PyPI; per-type modules added in #1314) to SARIF 2.1.0 results and is not selectable with `--format` until #1315; `advisory_url.rs` maps an advisory ID to its web page for the Markdown and SARIF formatters |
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
| `OptionalPorts<VREPO, MREPO, PCREPO, USIM, EREPO, YREPO>` | `src/application/use_cases/generate_sbom/mod.rs` | Bundles the six optional port implementations |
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
| `NonPyPiPackageView` / `NonPyPiPackagesReport` | `src/application/read_models/non_pypi_package.rs` | Read model for packages sourced from non-PyPI origins |
| `PythonIncompatibilityView` / `PythonCompatibilityReport` | `src/application/read_models/python_compatibility.rs` | Read model for packages incompatible with a target Python version |
| `CheckPythonCompatibilityUseCase` | `src/application/use_cases/check_python_compatibility.rs` | Fetches `requires_python` for all packages concurrently |
| `PythonCompatibilityChecker` | `src/sbom_generation/domain/services/python_compatibility_checker.rs` | Stateless domain service evaluating PEP 440 `Requires-Python` constraints |
| `ProgressBarHandle` | `src/application/use_cases/progress_bar.rs` | Shared indicatif progress-bar helper |
| `VersionJumpMagnitude` / `classify` / `VersionJumpView` / `version_jump_label` | `src/sbom_generation/domain/services/version_jump_classifier.rs`, `src/application/read_models/version_jump_view.rs`, `src/adapters/outbound/formatters/version_jump_label.rs` | Version jump labels (parent #1191) |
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

### Error Message Localization Policy (decided in #832, parent #821)

`--lang ja` localizes the error *frame* (`error_header`, `error_caused_by`) and the
error text of the **CLI and config layers only**. Error *payloads* originating in the
domain, adapter, and `shared::error` layers are permanently English. This is an
intentional, permanent limitation — not a gap to be closed later.

| Layer | Error text localized? | Where rendered |
|-------|----------------------|----------------|
| `src/main.rs` ad-hoc `bail!` | Yes (#833) | in place; `Messages` already in scope |
| `src/config.rs` | Yes (#834) | `src/cli/error_display.rs` renders typed `ConfigError` |
| `src/application/use_cases/generate_sbom/filtering.rs` `bail!` | Yes (#870) | in place; `self.locale` in scope |
| `src/adapters/outbound/filesystem/file_reader.rs` missing `pyproject.toml` | Yes (#870) | typed `ProjectConfigError`, localized in `filtering.rs` |
| `src/shared/error.rs` (`SbomError`) | **No — permanent** | n/a |
| `src/sbom_generation/` (domain `bail!`) | **No — permanent** | n/a |
| `src/adapters/outbound/network/`, `uv/`, `shared/security.rs` | **No — permanent** | n/a |

**Why `SbomError` payloads stay English (to be closed as won't-fix, see #835)**

1. Every variant interpolates a field that cannot be translated by us:
   `details` is the `Display` of a `std::io::Error` or `toml::de::Error`
   (third-party / OS-generated), and `suggestion` / `reason` / `hint` are
   free-form English assembled at ~25 construction sites across
   `shared/security.rs`, `adapters/outbound/filesystem/*`, and `application/dto/*`.
2. Localizing only the `#[error(...)]` templates would produce sentence-level
   language mixing (`uv.lock ファイルが見つかりません: /path … 💡 ヒント: Run \`uv lock\``),
   which is worse UX than a localized frame around consistently English internals.
3. Localization belongs at the CLI presentation boundary, where the `Locale` is known,
   not inside a shared error type that every layer constructs without a `Locale`
   (see "Invariant: error text is stringified only in the CLI layer" below). This
   reason does not rest on any external consumer: the library target is internal
   (see "Important Invariants" → the no-library-API invariant).
4. `src/main.rs` declares its own `mod shared;` while also importing `uv_sbom::config`,
   so `shared::error::SbomError` (binary copy) and `uv_sbom::shared::error::SbomError`
   (library copy) are distinct types. Downcast-based rendering of `SbomError` would
   silently fail depending on which copy raised the error.

**Why domain-layer `bail!` text stays English**

Localizing `src/sbom_generation/` would require the domain layer to import
`crate::i18n::Messages`, introducing a domain → presentation dependency that violates
the "Domain layer has no I/O" invariant above. These sites are defensive invariant
checks on internally-constructed data and are rarely user-reachable. If they must ever
be localized, the only acceptable route is typed domain errors rendered at the CLI
boundary — never an `i18n` import inside `src/sbom_generation/`.

**Invariant: error text is stringified only in the CLI layer**

New user-facing error text must be produced by `src/cli/error_display.rs` (to be
created in #834; until then, by a site that already holds `&Messages`), never by
embedding localized strings in
`src/config.rs`, `src/shared/`, `src/sbom_generation/`, or `src/adapters/`.
`src/config.rs` must stay free of any `i18n` dependency (see also the doc comment on
`warn_unknown_fields` in `src/cli/config_resolver/loader.rs`).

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

### Recent Incidents

- **2026-05-24 (Issue #598)**: Added `CveDeltaView` and `CveDeltaEntry` read model
  types with `#[allow(dead_code)]` in a standalone foundational PR. Free-form comment
  was not machine-scannable, so removal in #599 was not enforced. Fixed by Issue #604
  with the WIRE convention and the Step 4.0 cleanup gate.
