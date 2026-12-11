# Issue Label Conventions (canonical)

Single source of truth for which labels exist and which label an Issue gets when that
is not obvious from the list. Established by Issue #923, after #917 and #918 were both
filed as `enhancement` and #918's branch had to be renamed from `feature/` to `docs/`.

## Labels Reference

| Label | Purpose |
|-------|---------|
| `bug` | Bug fixes |
| `enhancement` | New features or improvements |
| `documentation` | Documentation updates |
| `refactor` | Code refactoring |
| `security` | Vulnerabilities or security-related issues |
| `ci` | CI/CD pipeline changes |
| `maintenance` | Maintenance tasks, dependency updates, CI/CD |
| `rust` | PRs that update Rust code |
| `dependencies` | PRs that update a dependency file |
| `good first issue` | Good for newcomers |
| `github_actions` | PRs that update GitHub Actions code |
| `priority: low` | Low priority, address when time permits |
| `priority: medium` | Normal priority |
| `priority: high` | High priority, address soon |
| `size: S` | Small: contained change, single module, ~1 day |
| `size: M` | Medium: 2–3 modules, new use case or formatter, 1–3 days |
| `size: L` | Large: cross-cutting, new domain service or port, 3–5 days |
| `size: XL` | Extra large: multi-module, safety-critical design, 1–2 weeks |

## Size Labels

Size labels estimate implementation effort for milestone planning. They measure
*work volume*, not urgency (which `priority:` covers).

| Size | Typical scope | Examples |
|------|---------------|---------|
| **S** | One module, one layer. Add a field, a small formatter section, or a classification check. | MAL advisory classification (#1246) |
| **M** | 2–3 modules across 2 layers. A new use case with its own read model and formatter section, plus CLI/config/i18n plumbing. | SARIF output (#1253), fresh-release check (#1245), VEX export (#1247) |
| **L** | Cross-cutting. A new domain service or port, possibly a new external crate, touching domain + application + adapter + CLI. | Remediation Plan (#1249), CycloneDX 1.7 + minimum-elements (#1248), reachability (#1252), SPDX expression + NOTICE (#1251) |
| **XL** | Multi-module with safety-critical design (file writing, rollback, multi-step orchestration). Needs design review before implementation. | `--apply-fix` (#1250) |

**When to assign**: at Issue creation or triage, before milestone assignment.
Size is an estimate — it does not block implementation if the actual effort differs.

## Label for `.claude/`-only Issues

An Issue whose changes are confined to `.claude/` (skills, agents, conventions,
instructions) gets the `documentation` label. If the change is a structural
reorganization (moving, splitting, or merging those files without changing what they
instruct), it gets `refactor`. It never gets `enhancement`.

- **Why**: these changes give end users nothing they can observe. The tool behaves
  the same afterwards, so they are process work, not enhancements.
- **Why it matters**: the branch prefix is derived from the label
  (`branching.md` → "Branch Naming (label → prefix)"), so a wrong label gives a
  wrong branch name.
- **Mixed Issues**: if the Issue also changes `src/`, user-facing docs, or other
  shipped files, label it by that change instead.
- The CHANGELOG consequence (no entry) is owned by `changelog.md` → "What Needs an
  Entry".
