//! Fresh release view structs for read model
//!
//! These structs provide a query-optimized view of locked package versions
//! that were published to PyPI within a configurable cooldown period, with the
//! elapsed time pre-computed for efficient reporting.

use chrono::{DateTime, Utc};

/// View representation of a single locked package version published recently.
///
/// All fields are pre-computed at construction time so consumers (formatters,
/// presenters) do not need to perform date arithmetic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreshReleaseView {
    /// Package name as listed in the lockfile
    pub name: String,
    /// Package version as listed in the lockfile
    pub version: String,
    /// Upload time of the locked version's most recent file on PyPI.
    ///
    /// Versions whose upload time is unknown are excluded at report
    /// construction time and never appear in this struct.
    pub upload_time: DateTime<Utc>,
    /// Whole days elapsed between `upload_time` and the report's reference time.
    ///
    /// Upload times in the future (clock skew) are reported as `0`.
    pub days_since_release: u64,
}

/// View representation of a fresh-release report.
///
/// Holds the locked versions published within the cooldown period along with
/// the threshold used to classify them, so downstream formatters can render
/// messages like "published within the last 7 days".
#[allow(dead_code)] // WIRE(#1310): remove when GenerateSbomUseCase calls CheckFreshReleasesUseCase
#[derive(Debug, Clone, Default)]
pub struct FreshReleaseReport {
    /// Locked versions published within the threshold, freshest first
    pub findings: Vec<FreshReleaseView>,
    /// Cooldown threshold (in days) used to build this report
    pub threshold_days: u64,
}

#[allow(dead_code)] // WIRE(#1310): remove when GenerateSbomUseCase calls CheckFreshReleasesUseCase
impl FreshReleaseReport {
    /// Returns the total number of fresh releases.
    pub fn total_count(&self) -> usize {
        self.findings.len()
    }

    /// Returns `true` when no fresh releases were found.
    pub fn is_empty(&self) -> bool {
        self.findings.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn make_view(name: &str, days: u64) -> FreshReleaseView {
        FreshReleaseView {
            name: name.to_string(),
            version: "1.0.0".to_string(),
            upload_time: Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap(),
            days_since_release: days,
        }
    }

    #[test]
    fn test_default_report_is_empty() {
        let report = FreshReleaseReport::default();
        assert!(report.is_empty());
        assert_eq!(report.total_count(), 0);
    }

    #[test]
    fn test_total_count() {
        let report = FreshReleaseReport {
            findings: vec![make_view("a", 0), make_view("b", 3)],
            threshold_days: 7,
        };
        assert_eq!(report.total_count(), 2);
        assert!(!report.is_empty());
        assert_eq!(report.threshold_days, 7);
    }

    #[test]
    fn test_view_clone_and_eq() {
        let a = make_view("my-pkg", 2);
        let b = a.clone();
        assert_eq!(a, b);
    }
}
