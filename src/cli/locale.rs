//! Pre-clap locale detection for localized `--help` output (#1190).
//!
//! clap renders `--help` inside `parse()`, so the help language must be known
//! before clap runs. [`detect_locale`] resolves it from the raw command-line
//! arguments and the POSIX locale environment variables, in this order:
//!
//! 1. `--lang <value>` / `--lang=<value>` in the raw arguments
//! 2. `LC_MESSAGES`
//! 3. `LANG`
//! 4. [`Locale::En`]
//!
//! This environment read exists only to pick the presentation language before
//! clap runs. It is **not** a config-resolution layer: `config_resolver` (and
//! `resolve_lang` in particular) stays free of environment variables, per the
//! "Config resolution order" invariant in `.claude/CLAUDE.md`.

use crate::i18n::Locale;

/// Detects the locale from the process arguments and environment, before clap
/// parses the arguments.
///
/// See the module documentation for the precedence order.
#[allow(dead_code)] // WIRE(#1236): remove when main.rs calls detect_locale
pub fn detect_locale() -> Locale {
    // `args_os` rather than `args`: `std::env::args()` panics on non-UTF-8
    // arguments, and this runs before clap gets a chance to report them.
    detect_locale_from(
        std::env::args_os()
            .skip(1)
            .map(|a| a.to_string_lossy().into_owned()),
        |key| std::env::var(key).ok(),
    )
}

/// Pure core of [`detect_locale`]: `args` excludes the program name, and `env`
/// looks up an environment variable by name.
fn detect_locale_from<I, F>(args: I, env: F) -> Locale
where
    I: IntoIterator<Item = String>,
    F: Fn(&str) -> Option<String>,
{
    if let Some(locale) = lang_from_args(args) {
        return locale;
    }
    locale_from_env(env)
}

/// Returns the locale named by the last `--lang` flag, if it names a supported
/// locale.
///
/// A missing or unsupported value yields `None`, so detection falls through to
/// the environment; clap reports the invalid flag afterwards. The value is not
/// lowercased, matching `parse_lang`, which is case-sensitive. Scanning stops
/// at `--`, after which arguments are not options.
fn lang_from_args<I>(args: I) -> Option<Locale>
where
    I: IntoIterator<Item = String>,
{
    let mut found: Option<Option<Locale>> = None;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        if arg == "--" {
            break;
        }
        if arg == "--lang" {
            found = Some(iter.next().as_deref().and_then(Locale::from_str));
        } else if let Some(value) = arg.strip_prefix("--lang=") {
            found = Some(Locale::from_str(value));
        }
    }
    found.flatten()
}

/// Resolves the locale from `LC_MESSAGES`, then `LANG`.
///
/// An empty variable counts as unset. A set but unrecognized value (`C`,
/// `POSIX`, `fr_FR`) yields [`Locale::En`] without consulting `LANG`, because
/// `LC_MESSAGES` overrides `LANG` for program messages.
fn locale_from_env<F>(env: F) -> Locale
where
    F: Fn(&str) -> Option<String>,
{
    ["LC_MESSAGES", "LANG"]
        .iter()
        .filter_map(|key| env(key))
        .find(|value| !value.is_empty())
        .and_then(|value| locale_from_env_value(&value))
        .unwrap_or_default()
}

/// Extracts the language code from a POSIX locale value (`ja_JP.UTF-8` →
/// `ja`) and maps it to a supported locale.
fn locale_from_env_value(value: &str) -> Option<Locale> {
    let code = value.split(['_', '.', '@']).next().unwrap_or_default();
    Locale::from_str(&code.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn detect(args: &[&str], env: &[(&str, &str)]) -> Locale {
        let env: HashMap<String, String> = env
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        detect_locale_from(args.iter().map(|s| s.to_string()), |key| {
            env.get(key).cloned()
        })
    }

    #[test]
    fn test_lang_flag_ja() {
        assert_eq!(detect(&["--lang", "ja"], &[]), Locale::Ja);
    }

    #[test]
    fn test_lang_flag_with_equals() {
        assert_eq!(detect(&["--lang=ja"], &[]), Locale::Ja);
    }

    #[test]
    fn test_lang_flag_among_other_args() {
        assert_eq!(
            detect(&["-f", "markdown", "--lang", "ja", "--help"], &[]),
            Locale::Ja
        );
    }

    #[test]
    fn test_lang_en_overrides_japanese_system_locale() {
        assert_eq!(
            detect(&["--lang", "en"], &[("LANG", "ja_JP.UTF-8")]),
            Locale::En
        );
        assert_eq!(
            detect(&["--lang=en"], &[("LC_MESSAGES", "ja_JP.UTF-8")]),
            Locale::En
        );
    }

    #[test]
    fn test_last_lang_flag_wins() {
        assert_eq!(detect(&["--lang", "en", "--lang", "ja"], &[]), Locale::Ja);
    }

    #[test]
    fn test_lang_env_fallback() {
        assert_eq!(detect(&[], &[("LANG", "ja_JP.UTF-8")]), Locale::Ja);
    }

    #[test]
    fn test_lc_messages_beats_lang() {
        assert_eq!(
            detect(
                &[],
                &[("LC_MESSAGES", "ja_JP.UTF-8"), ("LANG", "en_US.UTF-8")]
            ),
            Locale::Ja
        );
        assert_eq!(
            detect(
                &[],
                &[("LC_MESSAGES", "en_US.UTF-8"), ("LANG", "ja_JP.UTF-8")]
            ),
            Locale::En
        );
    }

    #[test]
    fn test_unrecognized_lc_messages_does_not_fall_through_to_lang() {
        assert_eq!(
            detect(&[], &[("LC_MESSAGES", "C"), ("LANG", "ja_JP.UTF-8")]),
            Locale::En
        );
    }

    #[test]
    fn test_empty_lc_messages_falls_through_to_lang() {
        assert_eq!(
            detect(&[], &[("LC_MESSAGES", ""), ("LANG", "ja_JP.UTF-8")]),
            Locale::Ja
        );
    }

    #[test]
    fn test_no_env_vars_defaults_to_en() {
        assert_eq!(detect(&[], &[]), Locale::En);
    }

    #[test]
    fn test_unsupported_env_locale_defaults_to_en() {
        assert_eq!(detect(&[], &[("LANG", "fr_FR.UTF-8")]), Locale::En);
        assert_eq!(detect(&[], &[("LANG", "POSIX")]), Locale::En);
    }

    #[test]
    fn test_lang_flag_without_value_falls_back_to_env() {
        assert_eq!(detect(&["--lang"], &[("LANG", "ja_JP.UTF-8")]), Locale::Ja);
        assert_eq!(detect(&["--lang"], &[]), Locale::En);
    }

    #[test]
    fn test_unsupported_lang_flag_falls_back_to_env() {
        assert_eq!(
            detect(&["--lang", "fr"], &[("LANG", "ja_JP.UTF-8")]),
            Locale::Ja
        );
        // Case-sensitive like `parse_lang`, which rejects `JA`.
        assert_eq!(detect(&["--lang", "JA"], &[]), Locale::En);
    }

    #[test]
    fn test_args_after_double_dash_are_ignored() {
        assert_eq!(
            detect(&["--", "--lang", "ja"], &[("LANG", "en_US.UTF-8")]),
            Locale::En
        );
    }

    #[test]
    fn test_env_value_variants() {
        assert_eq!(locale_from_env_value("ja"), Some(Locale::Ja));
        assert_eq!(locale_from_env_value("ja.UTF-8"), Some(Locale::Ja));
        assert_eq!(locale_from_env_value("ja@euro"), Some(Locale::Ja));
        assert_eq!(locale_from_env_value("JA_JP"), Some(Locale::Ja));
        assert_eq!(locale_from_env_value("en_US.UTF-8"), Some(Locale::En));
        assert_eq!(locale_from_env_value(""), None);
    }
}
