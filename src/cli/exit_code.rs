//! Exit-code mapping for scan modes: normal, `--diff`, and `--workspace` (#1278).
//!
//! `--incident` maps verdicts instead, see [`super::incident::incident_exit_code`].

use crate::shared::error::ExitCode;

/// Maps the outcome of a completed scan to the process exit code.
///
/// | Confirmed issues | Unevaluated findings | Exit code |
/// |------------------|----------------------|-----------|
/// | yes | any | 1 |
/// | no | 1 or more | 3, the same as a failed OSV batch query |
/// | no | none | 0 |
///
/// An unevaluated finding is one whose vulnerability details could not be
/// fetched, so it cannot be judged against a threshold. A confirmed issue takes
/// precedence, because it holds whatever the missing details would have said.
pub fn scan_exit_code(has_confirmed_issues: bool, unevaluated_count: usize) -> ExitCode {
    if has_confirmed_issues {
        ExitCode::VulnerabilitiesDetected
    } else if unevaluated_count > 0 {
        ExitCode::ApplicationError
    } else {
        ExitCode::Success
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scan_exit_code_clean_is_success() {
        assert_eq!(scan_exit_code(false, 0), ExitCode::Success);
    }

    #[test]
    fn test_scan_exit_code_unevaluated_only_is_application_error() {
        assert_eq!(scan_exit_code(false, 1), ExitCode::ApplicationError);
    }

    #[test]
    fn test_scan_exit_code_confirmed_issue_takes_precedence() {
        assert_eq!(scan_exit_code(true, 0), ExitCode::VulnerabilitiesDetected);
        assert_eq!(scan_exit_code(true, 2), ExitCode::VulnerabilitiesDetected);
    }
}
