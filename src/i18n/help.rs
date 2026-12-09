//! `--help` string table (#1190): the `HelpMessages` type and its per-locale
//! lookup. The tables themselves live in `en.rs` / `ja.rs`, next to `Messages`.

use super::en::EN_HELP_MESSAGES;
use super::ja::JA_HELP_MESSAGES;
use super::Locale;

/// Translatable strings for the CLI `--help` output (#1190).
///
/// One field per `Args` option (same name, same order as `src/cli/mod.rs`),
/// plus the program `about` text, the section headings, and two notes that
/// only the long `--help` output appends to an option's help. Each option
/// string is the option's short help — one line, without a trailing period
/// (clap would strip it) — and `cli::build_command` injects them all at
/// runtime, so the English table is the byte-for-byte baseline for `--help`.
///
/// Kept separate from [`Messages`](super::Messages): these are short option descriptions, not
/// report text, and can be tested independently.
///
/// Adding a field? Follow `.claude/conventions/i18n.md` → "`--help` strings":
/// also add it to `all_help_fields!` in `mod tests` (compile-enforced) and a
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
    pub ignore_cve: &'static str,
    pub check_license: &'static str,
    pub check_abandoned: &'static str,
    pub abandoned_threshold_days: &'static str,
    pub check_yanked: &'static str,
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

    // Long-help-only notes: `--help` prints them after the option's help,
    // separated by a blank line; `-h` does not. Full sentences, so they keep
    // their trailing period.
    pub explain_note: &'static str,
    pub show_dependency_tree_note: &'static str,
}

impl HelpMessages {
    /// Return the static `--help` string table for the given locale.
    ///
    /// `Locale::Ja` currently returns the English table; Japanese strings are
    /// added in #1237.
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

    /// Expands to `[(field_name, en_value); N]` for every listed `HelpMessages` field.
    ///
    /// When adding a field to `HelpMessages`, add its name here too. The exhaustive
    /// destructure (deliberately no `..`) makes an unlisted field a compile error.
    macro_rules! all_help_fields {
        ($($f:ident),+ $(,)?) => {{
            let HelpMessages { $($f: _),+ } = &EN_HELP_MESSAGES;
            [$((stringify!($f), EN_HELP_MESSAGES.$f)),+]
        }};
    }

    #[test]
    fn test_all_help_fields_non_empty() {
        let fields = all_help_fields!(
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
            ignore_cve,
            check_license,
            check_abandoned,
            abandoned_threshold_days,
            check_yanked,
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
            explain_note,
            show_dependency_tree_note,
        );
        // 33 options + about + 2 section headings + 2 long-help notes.
        assert_eq!(fields.len(), 38);
        for (name, en) in fields {
            assert!(!en.trim().is_empty(), "empty EN help string for {name}");
            // Short help is one line without a trailing period: clap strips a
            // trailing period from derived short help, so a stored one would
            // make `--help` differ from the pre-#1236 output. The long-help
            // notes are full sentences and keep theirs.
            if !name.ends_with("_note") {
                assert!(
                    !en.ends_with('.'),
                    "EN help string for {name} ends with '.'"
                );
            }
            assert!(!en.contains('\n'), "EN help string for {name} spans lines");
        }
    }

    #[test]
    fn test_help_for_locale_en_returns_english_table() {
        let help = HelpMessages::for_locale(Locale::En);
        assert!(std::ptr::eq(help, &EN_HELP_MESSAGES));
        assert_eq!(
            help.about,
            "Generate SBOMs for Python projects managed by uv"
        );
        assert_eq!(help.usage_heading, "Usage");
        assert_eq!(help.options_heading, "Options");
    }

    #[test]
    fn test_help_for_locale_ja_falls_back_to_english_until_translated() {
        // Temporary fallback; replace with JA assertions in #1237.
        let help = HelpMessages::for_locale(Locale::Ja);
        assert!(std::ptr::eq(help, &EN_HELP_MESSAGES));
    }
}
