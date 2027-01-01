# Error Message Localization Policy (canonical)

Single source of truth for which layers' error text is localized. Decided in
Issue #832 (parent #821); moved here from `.claude/CLAUDE.md` in #1324
(parent #1288), where CLAUDE.md now links to this file instead of restating it.

`--lang ja` localizes the error *frame* (`error_header`, `error_caused_by`) and the
error text of the **CLI and config layers only**. Error *payloads* originating in the
domain, adapter, and `shared::error` layers are permanently English. This is an
intentional, permanent limitation — not a gap to be closed later.

| Layer | Error text localized? | Where rendered |
|-------|----------------------|----------------|
| `src/cli/entrypoint.rs` ad-hoc `bail!` | Yes (#833) | in place; `Messages` already in scope |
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
   (see `.claude/CLAUDE.md` → "Important Invariants" → the no-library-API invariant).
4. *(Historical, resolved by #1374/#1375.)* `main.rs` formerly declared its own
   `mod shared;`, creating distinct binary and library copies of `SbomError` that
   would break downcast-based rendering. Since #1375, `main.rs` is a thin wrapper;
   this concern no longer applies. Reasons 1–3 independently sustain the policy.

**Why domain-layer `bail!` text stays English**

Localizing `src/sbom_generation/` would require the domain layer to import
`crate::i18n::Messages`, introducing a domain → presentation dependency that violates
the "Domain layer has no I/O" invariant in `.claude/CLAUDE.md` →
"Important Invariants". These sites are defensive invariant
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
