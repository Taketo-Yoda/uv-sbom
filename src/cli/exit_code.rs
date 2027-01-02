//! Exit-code mapping for scan modes: normal, `--diff`, and `--workspace` (#1285).
//!
//! [`ScanFindings`] is the single place that documents which findings affect
//! exit codes and which do not.  Each scan mode constructs it from its own
//! result shape, then calls [`ScanFindings::exit_code`] for the uniform mapping.
//!
//! `--incident` maps verdicts instead, see [`super::incident::incident_exit_code`].

use crate::application::dto::SbomResponse;
use crate::shared::error::ExitCode;

/// The two dimensions that determine a scan's exit code.
///
/// Constructed by each scan mode from its own result shape, then mapped
/// to an [`ExitCode`] by [`ScanFindings::exit_code`].
///
/// ## Which findings affect the exit code
///
/// | Finding kind                     | Affects exit code? |
/// |----------------------------------|--------------------|
/// | Vulnerabilities above threshold  | yes                |
/// | License violations               | yes                |
/// | Abandoned packages               | yes                |
/// | Yanked packages                  | yes                |
/// | Non-PyPI packages                | no                 |
/// | Python compatibility issues      | no                 |
/// | Fresh releases                   | no                 |
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanFindings {
    pub has_confirmed_issues: bool,
    pub unevaluated_count: usize,
}

impl ScanFindings {
    /// Maps findings to the process exit code.
    ///
    /// | Confirmed issues | Unevaluated findings | Exit code |
    /// |------------------|----------------------|-----------|
    /// | yes              | any                  | 1         |
    /// | no               | 1 or more            | 3         |
    /// | no               | none                 | 0         |
    pub fn exit_code(&self) -> ExitCode {
        if self.has_confirmed_issues {
            ExitCode::VulnerabilitiesDetected
        } else if self.unevaluated_count > 0 {
            ExitCode::ApplicationError
        } else {
            ExitCode::Success
        }
    }

    /// Builds `ScanFindings` from a full SBOM scan response.
    ///
    /// This is the authoritative definition of which SBOM findings cause exit 1.
    /// Must be called before fields are moved out of `response`.
    pub fn from_scan_response(response: &SbomResponse) -> Self {
        let has_abandoned = response
            .abandoned_packages_report
            .as_ref()
            .map(|r| !r.is_empty())
            .unwrap_or(false);
        let has_yanked = response
            .yanked_packages_report
            .as_ref()
            .map(|r| !r.is_empty())
            .unwrap_or(false);
        Self {
            has_confirmed_issues: response.has_vulnerabilities_above_threshold
                || response.has_license_violations
                || has_abandoned
                || has_yanked,
            unevaluated_count: response.unevaluated_vulnerability_count(),
        }
    }

    /// Builds `ScanFindings` from a diff mode's CVE delta counts.
    ///
    /// A newly introduced vulnerability that is not unevaluated is a confirmed
    /// issue.
    pub fn from_diff_delta(total_new_count: usize, unevaluated_new_count: usize) -> Self {
        Self {
            has_confirmed_issues: total_new_count > unevaluated_new_count,
            unevaluated_count: unevaluated_new_count,
        }
    }

    /// Merges findings across workspace members.
    ///
    /// Confirmed issues are OR-ed; unevaluated counts are summed.
    pub fn merge(self, other: Self) -> Self {
        Self {
            has_confirmed_issues: self.has_confirmed_issues || other.has_confirmed_issues,
            unevaluated_count: self.unevaluated_count + other.unevaluated_count,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::read_models::abandoned_package::{
        AbandonedPackageView, AbandonedPackagesReport,
    };
    use crate::application::read_models::yanked_package::{
        YankedPackageView, YankedPackagesReport,
    };
    use crate::sbom_generation::domain::SbomMetadata;
    use chrono::NaiveDate;

    #[test]
    fn exit_code_clean_is_success() {
        let f = ScanFindings {
            has_confirmed_issues: false,
            unevaluated_count: 0,
        };
        assert_eq!(f.exit_code(), ExitCode::Success);
    }

    #[test]
    fn exit_code_unevaluated_only_is_application_error() {
        let f = ScanFindings {
            has_confirmed_issues: false,
            unevaluated_count: 1,
        };
        assert_eq!(f.exit_code(), ExitCode::ApplicationError);
    }

    #[test]
    fn exit_code_confirmed_issue_takes_precedence() {
        let no_uneval = ScanFindings {
            has_confirmed_issues: true,
            unevaluated_count: 0,
        };
        let with_uneval = ScanFindings {
            has_confirmed_issues: true,
            unevaluated_count: 2,
        };
        assert_eq!(no_uneval.exit_code(), ExitCode::VulnerabilitiesDetected);
        assert_eq!(with_uneval.exit_code(), ExitCode::VulnerabilitiesDetected);
    }

    #[test]
    fn from_diff_delta_no_new_vulns() {
        let f = ScanFindings::from_diff_delta(0, 0);
        assert!(!f.has_confirmed_issues);
        assert_eq!(f.unevaluated_count, 0);
        assert_eq!(f.exit_code(), ExitCode::Success);
    }

    #[test]
    fn from_diff_delta_all_unevaluated() {
        let f = ScanFindings::from_diff_delta(2, 2);
        assert!(!f.has_confirmed_issues);
        assert_eq!(f.unevaluated_count, 2);
        assert_eq!(f.exit_code(), ExitCode::ApplicationError);
    }

    #[test]
    fn from_diff_delta_some_confirmed() {
        let f = ScanFindings::from_diff_delta(3, 1);
        assert!(f.has_confirmed_issues);
        assert_eq!(f.unevaluated_count, 1);
        assert_eq!(f.exit_code(), ExitCode::VulnerabilitiesDetected);
    }

    #[test]
    fn merge_ors_issues_and_sums_unevaluated() {
        let a = ScanFindings {
            has_confirmed_issues: false,
            unevaluated_count: 1,
        };
        let b = ScanFindings {
            has_confirmed_issues: true,
            unevaluated_count: 2,
        };
        let merged = a.merge(b);
        assert!(merged.has_confirmed_issues);
        assert_eq!(merged.unevaluated_count, 3);
    }

    fn test_metadata() -> SbomMetadata {
        SbomMetadata::new(
            "2027-01-01T00:00:00Z".into(),
            "uv-sbom".into(),
            "0.0.0".into(),
            "urn:uuid:test".into(),
        )
    }

    #[test]
    fn from_scan_response_clean_response() {
        let response = SbomResponse::builder()
            .metadata(test_metadata())
            .build()
            .unwrap();
        let f = ScanFindings::from_scan_response(&response);
        assert!(!f.has_confirmed_issues);
        assert_eq!(f.unevaluated_count, 0);
    }

    #[test]
    fn from_scan_response_with_vulnerabilities() {
        let response = SbomResponse::builder()
            .metadata(test_metadata())
            .has_vulnerabilities_above_threshold(true)
            .build()
            .unwrap();
        let f = ScanFindings::from_scan_response(&response);
        assert!(f.has_confirmed_issues);
    }

    #[test]
    fn from_scan_response_with_license_violations() {
        let response = SbomResponse::builder()
            .metadata(test_metadata())
            .has_license_violations(true)
            .build()
            .unwrap();
        let f = ScanFindings::from_scan_response(&response);
        assert!(f.has_confirmed_issues);
    }

    #[test]
    fn from_scan_response_with_abandoned_packages() {
        let report = AbandonedPackagesReport {
            packages: vec![AbandonedPackageView {
                name: "stale-pkg".into(),
                version: "1.0.0".into(),
                last_release_date: NaiveDate::from_ymd_opt(2025, 1, 1).unwrap(),
                days_inactive: 800,
                is_direct: true,
            }],
            threshold_days: 730,
        };
        let response = SbomResponse::builder()
            .metadata(test_metadata())
            .abandoned_packages_report(report)
            .build()
            .unwrap();
        let f = ScanFindings::from_scan_response(&response);
        assert!(f.has_confirmed_issues);
    }

    #[test]
    fn from_scan_response_with_yanked_packages() {
        let report = YankedPackagesReport {
            packages: vec![YankedPackageView {
                name: "yanked-pkg".into(),
                version: "1.0.0".into(),
                reason: None,
                is_direct: false,
            }],
        };
        let response = SbomResponse::builder()
            .metadata(test_metadata())
            .yanked_packages_report(report)
            .build()
            .unwrap();
        let f = ScanFindings::from_scan_response(&response);
        assert!(f.has_confirmed_issues);
    }

    #[test]
    fn from_scan_response_non_pypi_and_compat_do_not_affect_exit() {
        let response = SbomResponse::builder()
            .metadata(test_metadata())
            .build()
            .unwrap();
        let f = ScanFindings::from_scan_response(&response);
        assert!(!f.has_confirmed_issues);
        assert_eq!(f.exit_code(), ExitCode::Success);
    }

    #[test]
    fn merge_no_issues_remains_clean() {
        let a = ScanFindings {
            has_confirmed_issues: false,
            unevaluated_count: 0,
        };
        let b = ScanFindings {
            has_confirmed_issues: false,
            unevaluated_count: 0,
        };
        assert_eq!(a.merge(b).exit_code(), ExitCode::Success);
    }
}
