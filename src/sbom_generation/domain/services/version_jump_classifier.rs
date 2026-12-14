//! Version jump classification (#1191, #1268).
//!
//! Classifies the change between two PEP 440 versions as a major, minor, or patch
//! jump. The label is a factual description of which release segment changed, not a
//! compatibility judgment.
//!
//! Pure domain logic: no I/O and no serde.

use pep440_rs::Version;
use std::str::FromStr;

/// A first release segment at or above this value is treated as a calendar
/// version (e.g. `certifi 2023.7.22`), for which major/minor/patch is meaningless.
pub const CALVER_YEAR_THRESHOLD: u64 = 2000;

/// Magnitude of a version change, determined by the first release segment that differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionJumpMagnitude {
    Major,
    Minor,
    Patch,
}

/// Classifies the jump from `from` to `to`.
///
/// Returns `None` when either version is not valid PEP 440, when either looks like
/// a calendar version (first release segment ≥ [`CALVER_YEAR_THRESHOLD`]), or when
/// the release segments are equal. Pre-, post-, dev-release and local suffixes are
/// ignored. A different epoch is a major jump. Missing trailing release segments
/// compare as `0`, so `1.2` and `1.2.0` are equal.
pub fn classify(from: &str, to: &str) -> Option<VersionJumpMagnitude> {
    let from = Version::from_str(from.trim()).ok()?;
    let to = Version::from_str(to.trim()).ok()?;
    classify_parsed(&from, &to)
}

fn classify_parsed(from: &Version, to: &Version) -> Option<VersionJumpMagnitude> {
    let (from_release, to_release) = (from.release(), to.release());

    let is_calver = |release: &[u64]| {
        release
            .first()
            .is_some_and(|&first| first >= CALVER_YEAR_THRESHOLD)
    };
    if is_calver(from_release) || is_calver(to_release) {
        return None;
    }

    if from.epoch() != to.epoch() {
        return Some(VersionJumpMagnitude::Major);
    }

    let len = from_release.len().max(to_release.len());
    let first_difference = (0..len).find(|&i| {
        from_release.get(i).copied().unwrap_or(0) != to_release.get(i).copied().unwrap_or(0)
    })?;

    Some(match first_difference {
        0 => VersionJumpMagnitude::Major,
        1 => VersionJumpMagnitude::Minor,
        _ => VersionJumpMagnitude::Patch,
    })
}

#[cfg(test)]
mod tests {
    use super::VersionJumpMagnitude::{Major, Minor, Patch};
    use super::*;

    #[test]
    fn test_semver_major_minor_patch() {
        assert_eq!(classify("1.26.5", "2.0.7"), Some(Major));
        assert_eq!(classify("2.28.0", "2.32.3"), Some(Minor));
        assert_eq!(classify("1.26.5", "1.26.18"), Some(Patch));
    }

    #[test]
    fn test_high_major_semver_is_major() {
        assert_eq!(classify("41.0.0", "42.0.0"), Some(Major));
        assert_eq!(classify("68.0.0", "68.1.0"), Some(Minor));
    }

    #[test]
    fn test_calver_returns_none() {
        assert_eq!(classify("2023.7.22", "2024.2.2"), None);
        assert_eq!(classify("2023.7.22", "2023.7.23"), None);
    }

    #[test]
    fn test_calver_on_either_side_returns_none() {
        assert_eq!(classify("1.0.0", "2024.1.1"), None);
        assert_eq!(classify("2024.1.1", "1.0.0"), None);
    }

    #[test]
    fn test_calver_threshold_boundary() {
        assert_eq!(classify("1999.0", "1999.1"), Some(Minor));
        assert_eq!(classify("2000.0", "2000.1"), None);
    }

    #[test]
    fn test_epoch_change_is_major() {
        assert_eq!(classify("1.0.0", "1!1.0.0"), Some(Major));
        assert_eq!(classify("1!1.0.0", "1!1.0.1"), Some(Patch));
    }

    #[test]
    fn test_suffixes_are_ignored() {
        assert_eq!(classify("1.0.0", "1.0.1.post1"), Some(Patch));
        assert_eq!(classify("1.0.0rc1", "1.1.0"), Some(Minor));
        assert_eq!(classify("1.0.0.dev3", "2.0.0"), Some(Major));
        assert_eq!(classify("1.0.0+local", "1.0.1"), Some(Patch));
        assert_eq!(classify("2.0.0rc1", "2.0.0"), None);
    }

    #[test]
    fn test_unparseable_returns_none() {
        assert_eq!(classify("not-a-version", "1.0.0"), None);
        assert_eq!(classify("1.0.0", "abc123def"), None);
        assert_eq!(classify("", ""), None);
    }

    #[test]
    fn test_classify_operator_prefixed_version_returns_none() {
        // Fixed versions are bare PEP 440 versions (selected by
        // `AdvisoryRangeMatcher`); a specifier is not a version and gets no label.
        assert_eq!(classify("1.0.0", ">= 2.0.0"), None);
    }

    #[test]
    fn test_equal_versions_return_none() {
        assert_eq!(classify("1.2.3", "1.2.3"), None);
        assert_eq!(classify("1.2", "1.2.0"), None);
    }

    #[test]
    fn test_different_segment_counts() {
        assert_eq!(classify("1.2", "1.2.1"), Some(Patch));
        assert_eq!(classify("1.2.0", "1.3"), Some(Minor));
        assert_eq!(classify("1", "2.0.0"), Some(Major));
        assert_eq!(classify("1.2.3", "1.2.3.1"), Some(Patch));
    }

    #[test]
    fn test_downgrade_is_still_classified() {
        assert_eq!(classify("2.0.0", "1.9.0"), Some(Major));
    }
}
