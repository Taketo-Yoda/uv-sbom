//! `--help` string table (#1190): the `HelpMessages` type and its per-locale
//! lookup. The tables live in `help/en.rs` and `help/ja.rs`, separate from the
//! `Messages` catalogs; the EN/JA cross-locale tests live here, in `mod tests`.

mod en;
mod ja;

use super::Locale;
use en::EN_HELP_MESSAGES;
use ja::JA_HELP_MESSAGES;

/// Translatable strings for the CLI `--help` output (#1190).
///
/// One field per `Args` option (same name, same order as `src/cli/mod.rs`),
/// plus the program `about` text, the section headings, the built-in
/// `-h, --help` / `-V, --version` descriptions, and two notes that
/// only the long `--help` output appends to an option's help. Each option
/// string is the option's short help — one line, without a trailing period
/// (clap would strip it) — and `cli::build_command` injects them all at
/// runtime, so the English table is the byte-for-byte baseline for `--help`.
///
/// Kept separate from [`Messages`](super::Messages): these are short option descriptions, not
/// report text, and can be tested independently.
///
/// Adding a field? Follow `.claude/conventions/i18n.md` → "`--help` strings":
/// add it to both tables, to `all_help_fields!` in `mod tests` below
/// (compile-enforced), and a
/// matching `mut_arg` to `build_command` in `src/cli/mod.rs` (checked at test
/// time by `test_build_command_sets_help_for_every_option`).
pub struct HelpMessages {
    // Program description and section headings (clap appends the `:`)
    pub about: &'static str,
    pub usage_heading: &'static str,
    pub options_heading: &'static str,

    // Options, in `Args` declaration order
    pub format: &'static str,
    pub path: &'static str,
    pub output: &'static str,
    pub exclude: &'static str,
    pub dry_run: &'static str,
    pub no_check_cve: &'static str,
    pub severity_threshold: &'static str,
    pub cvss_threshold: &'static str,
    pub suggest_fix: &'static str,
    pub verify_links: &'static str,
    pub config: &'static str,
    pub no_config: &'static str,
    pub ignore_cve: &'static str,
    pub check_license: &'static str,
    pub check_abandoned: &'static str,
    pub abandoned_threshold_days: &'static str,
    pub check_yanked: &'static str,
    pub check_fresh_releases: &'static str,
    pub fresh_release_days: &'static str,
    pub check_non_pypi: &'static str,
    pub check_exploitability: &'static str,
    pub license_allow: &'static str,
    pub license_deny: &'static str,
    pub init: &'static str,
    pub workspace: &'static str,
    pub diff: &'static str,
    pub lang: &'static str,
    pub exclude_groups: &'static str,
    pub production_only: &'static str,
    pub target_python: &'static str,
    pub explain: &'static str,
    pub baseline: &'static str,
    pub update_baseline: &'static str,
    pub show_dependency_tree: &'static str,
    pub dependency_tree_depth: &'static str,
    pub incident: &'static str,
    pub check_minimum_elements: &'static str,
    pub export_vex: &'static str,

    // clap's built-in `-h, --help` and `-V, --version` flags (#1259), rendered
    // last, help before version. `help` is shown by `-h`, `help_long` by
    // `--help`; `build_command` adds them with `.arg` rather than `mut_arg`.
    pub help: &'static str,
    pub help_long: &'static str,
    pub version: &'static str,

    // Long-help-only notes: `--help` prints them after the option's help,
    // separated by a blank line; `-h` does not. Full sentences, so they keep
    // their trailing period.
    pub explain_note: &'static str,
    pub show_dependency_tree_note: &'static str,
}

impl HelpMessages {
    /// Return the static `--help` string table for the given locale.
    pub fn for_locale(locale: Locale) -> &'static Self {
        match locale {
            Locale::En => &EN_HELP_MESSAGES,
            Locale::Ja => &JA_HELP_MESSAGES,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Expands to `[(field_name, en_value, ja_value); N]` for every listed
    /// `HelpMessages` field.
    ///
    /// When adding a field to `HelpMessages`, add its name here too. The exhaustive
    /// destructure (deliberately no `..`) makes an unlisted field a compile error.
    macro_rules! all_help_fields {
        ($($f:ident),+ $(,)?) => {{
            let HelpMessages { $($f: _),+ } = &EN_HELP_MESSAGES;
            [$((stringify!($f), EN_HELP_MESSAGES.$f, JA_HELP_MESSAGES.$f)),+]
        }};
    }

    /// 38 options + `about` + 2 section headings + 3 built-in flag descriptions
    /// + 2 long-help notes.
    fn help_fields() -> [(&'static str, &'static str, &'static str); 46] {
        all_help_fields!(
            about,
            usage_heading,
            options_heading,
            format,
            path,
            output,
            exclude,
            dry_run,
            no_check_cve,
            severity_threshold,
            cvss_threshold,
            suggest_fix,
            verify_links,
            config,
            no_config,
            ignore_cve,
            check_license,
            check_abandoned,
            abandoned_threshold_days,
            check_yanked,
            check_fresh_releases,
            fresh_release_days,
            check_non_pypi,
            check_exploitability,
            license_allow,
            license_deny,
            init,
            workspace,
            diff,
            lang,
            exclude_groups,
            production_only,
            target_python,
            explain,
            baseline,
            update_baseline,
            show_dependency_tree,
            dependency_tree_depth,
            incident,
            check_minimum_elements,
            export_vex,
            help,
            help_long,
            version,
            explain_note,
            show_dependency_tree_note,
        )
    }

    /// Every `--help` string, in both locales, is one non-empty line. Short help
    /// has no trailing `.` / `。` (clap strips a trailing period from derived
    /// short help, so the English table omits it to match the pre-#1236 output,
    /// and Japanese follows suit); the long-help notes are full sentences.
    #[test]
    fn test_all_help_fields_shape() {
        for (name, en, ja) in help_fields() {
            for (locale, text) in [("EN", en), ("JA", ja)] {
                assert!(
                    !text.trim().is_empty(),
                    "empty {locale} help string for {name}"
                );
                assert!(
                    !text.contains('\n'),
                    "{locale} help string for {name} spans lines"
                );
                if !name.ends_with("_note") {
                    assert!(
                        !text.ends_with('.') && !text.ends_with('。'),
                        "{locale} help string for {name} ends with a period"
                    );
                }
            }
        }
    }

    /// The Japanese table is a translation of the English one: same `{}`
    /// placeholder count, and every `--flag` the English text names is also
    /// named in the Japanese text, so a translation cannot drop an option
    /// reference.
    #[test]
    fn test_all_help_fields_cross_locale_parity() {
        for (name, en, ja) in help_fields() {
            assert_eq!(
                en.matches("{}").count(),
                ja.matches("{}").count(),
                "placeholder count mismatch in help field `{name}`"
            );
            for flag in en
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
                .filter(|t| t.starts_with("--") && t.len() > 2)
            {
                assert!(
                    ja.contains(flag),
                    "JA help string for `{name}` does not mention {flag}"
                );
            }
            assert_ne!(en, ja, "JA help string for `{name}` is untranslated");
        }
    }
}
