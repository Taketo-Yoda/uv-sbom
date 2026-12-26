use crate::application::dto::OutputFormat;
use crate::i18n::Messages;
use crate::sbom_generation::domain::license_policy::{LicensePolicy, UnknownLicenseHandling};

/// Prints deprecation/no-effect warnings for CLI flags that don't apply given the
/// rest of the invocation (e.g. `--verify-links` combined with `--format json`).
///
/// Gates on the resolved `format` (`MergedConfig.format`) rather than the raw CLI
/// `args.format`, so a `format: markdown` set only via config file (no `--format`
/// flag) correctly suppresses these warnings (fixed in #822; previously gated on
/// `args.format`, which ignored the config file).
///
/// `check_license` must be the resolved `MergedConfig.check_license`, not the raw
/// CLI `args.check_license` (fixed in #828; previously gated on `args.check_license`,
/// which stays `false` when no `--check-license` flag is passed, even if the config
/// file enables it via `check_license: true`). `verify_links` stays sourced from the
/// raw CLI flag since `MergedConfig` has no config-file tier for it — `args.verify_links`
/// is already the fully resolved value.
pub(super) fn print_startup_warnings(
    check_license: bool,
    verify_links: bool,
    format: OutputFormat,
    msgs: &Messages,
) {
    if check_license && format == OutputFormat::Json {
        eprintln!("{}", msgs.warn_check_license_no_effect);
        eprintln!("{}", msgs.warn_check_license_json_detail);
        eprintln!("{}", msgs.warn_check_license_json_hint);
        eprintln!();
    }

    if verify_links && format == OutputFormat::Json {
        eprintln!("{}", msgs.warn_verify_links_no_effect);
        eprintln!("{}", msgs.warn_verify_links_json_detail);
        eprintln!("{}", msgs.warn_verify_links_json_hint);
        eprintln!();
    }
}

/// Whether `--check-license` would run without any license allow/deny list (#1279).
///
/// True when license checking is on, the output format renders license results
/// (JSON already gets the "no effect" warning), and the resolved policy has empty
/// `allow` and `deny` lists. A policy with `unknown: deny` is excluded: packages
/// with no license are still flagged, so the check is not a no-op.
fn should_warn_no_license_policy(
    check_license: bool,
    format: OutputFormat,
    policy: Option<&LicensePolicy>,
) -> bool {
    check_license
        && format != OutputFormat::Json
        && policy.is_some_and(|p| {
            p.allow.is_empty() && p.deny.is_empty() && p.unknown != UnknownLicenseHandling::Deny
        })
}

/// Warns that `--check-license` has no allow/deny list to check against (#1279).
pub(super) fn warn_if_no_license_policy(
    check_license: bool,
    format: OutputFormat,
    policy: Option<&LicensePolicy>,
    msgs: &Messages,
) {
    if should_warn_no_license_policy(check_license, format, policy) {
        eprintln!("{}", msgs.warn_check_license_no_policy);
        eprintln!();
    }
}

/// Version in which the SBOM default output format changes to Markdown (#1071).
const FORMAT_DEFAULT_CHANGE_VERSION: &str = "5.0.0";

/// Returns `true` when neither `--format` nor the config file's `format` key is
/// set, i.e. `resolve_format` falls through to the JSON default.
///
/// Presence-based on purpose: `validate_config` rejects any config `format`
/// that does not parse (#1072), so presence means a valid value is set.
fn format_was_defaulted(cli: Option<OutputFormat>, config_format: Option<&str>) -> bool {
    cli.is_none() && config_format.is_none()
}

/// Prints the localized warning that the default output format changes from
/// JSON to Markdown in v5.0.0, when the format was defaulted (#1070).
///
/// Called only from the non-incident paths (`run`, `run_workspace`, `run_diff`);
/// `--incident` already defaults to Markdown.
pub(super) fn warn_if_format_defaulted(
    cli: Option<OutputFormat>,
    config_format: Option<&str>,
    msgs: &Messages,
) {
    if format_was_defaulted(cli, config_format) {
        eprintln!(
            "{}",
            Messages::format(
                msgs.warn_format_default_changing,
                &[FORMAT_DEFAULT_CHANGE_VERSION]
            )
        );
        eprintln!();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(allow: &[&str], deny: &[&str], unknown: UnknownLicenseHandling) -> LicensePolicy {
        let allow: Vec<String> = allow.iter().map(|s| s.to_string()).collect();
        let deny: Vec<String> = deny.iter().map(|s| s.to_string()).collect();
        LicensePolicy::new(&allow, &deny, unknown)
    }

    #[test]
    fn test_should_warn_no_license_policy_true_for_empty_warn_policy() {
        let p = policy(&[], &[], UnknownLicenseHandling::Warn);
        assert!(should_warn_no_license_policy(
            true,
            OutputFormat::Markdown,
            Some(&p)
        ));
    }

    #[test]
    fn test_should_warn_no_license_policy_true_for_empty_allow_policy() {
        let p = policy(&[], &[], UnknownLicenseHandling::Allow);
        assert!(should_warn_no_license_policy(
            true,
            OutputFormat::Markdown,
            Some(&p)
        ));
    }

    #[test]
    fn test_should_warn_no_license_policy_false_when_check_license_off() {
        let p = policy(&[], &[], UnknownLicenseHandling::Warn);
        assert!(!should_warn_no_license_policy(
            false,
            OutputFormat::Markdown,
            Some(&p)
        ));
        assert!(!should_warn_no_license_policy(
            false,
            OutputFormat::Markdown,
            None
        ));
    }

    #[test]
    fn test_should_warn_no_license_policy_false_for_json_format() {
        let p = policy(&[], &[], UnknownLicenseHandling::Warn);
        assert!(!should_warn_no_license_policy(
            true,
            OutputFormat::Json,
            Some(&p)
        ));
    }

    #[test]
    fn test_should_warn_no_license_policy_false_with_allow_or_deny_list() {
        let allow = policy(&["MIT"], &[], UnknownLicenseHandling::Warn);
        let deny = policy(&[], &["GPL*"], UnknownLicenseHandling::Warn);
        assert!(!should_warn_no_license_policy(
            true,
            OutputFormat::Markdown,
            Some(&allow)
        ));
        assert!(!should_warn_no_license_policy(
            true,
            OutputFormat::Markdown,
            Some(&deny)
        ));
    }

    #[test]
    fn test_should_warn_no_license_policy_false_when_unknown_is_deny() {
        let p = policy(&[], &[], UnknownLicenseHandling::Deny);
        assert!(!should_warn_no_license_policy(
            true,
            OutputFormat::Markdown,
            Some(&p)
        ));
    }

    #[test]
    fn test_format_was_defaulted_when_cli_and_config_unset() {
        assert!(format_was_defaulted(None, None));
    }

    #[test]
    fn test_format_was_defaulted_false_with_cli_format() {
        assert!(!format_was_defaulted(Some(OutputFormat::Json), None));
        assert!(!format_was_defaulted(Some(OutputFormat::Markdown), None));
    }

    #[test]
    fn test_format_was_defaulted_false_with_config_format() {
        assert!(!format_was_defaulted(None, Some("json")));
        assert!(!format_was_defaulted(None, Some("markdown")));
    }

    #[test]
    fn test_format_was_defaulted_presence_based_ignores_value() {
        assert!(!format_was_defaulted(None, Some("xml")));
    }

    #[test]
    fn test_format_was_defaulted_false_with_cli_and_config() {
        assert!(!format_was_defaulted(
            Some(OutputFormat::Json),
            Some("markdown")
        ));
    }
}
