//! Maps OSV `affected` entries onto domain `AffectedPackage`s.
//!
//! Shared by `--incident` mode and the batch CVE path (#1218) through
//! `OsvClient::to_advisory`: both evaluate the result with the domain
//! `AdvisoryRangeMatcher`, so a change to the filtering here changes the
//! fixed version `--check-cve` / `--suggest-fix` report as well.

use super::dto::{OsvAffected, OsvEvent, OsvVulnerability};
use crate::sbom_generation::domain::advisory::{AffectedPackage, AffectedRange};

/// OSV's spelling of the PyPI ecosystem in `affected[].package.ecosystem`.
const ECOSYSTEM_PYPI: &str = "PyPI";
/// The only range type evaluated (GIT commit ranges and SEMVER are dropped).
const RANGE_TYPE_ECOSYSTEM: &str = "ECOSYSTEM";

/// Maps every `affected` entry of `osv_vuln`.
///
/// Keeps only entries whose ecosystem is exactly `"PyPI"` (the spelling OSV
/// uses for every PyPI record) and, within them, only `ECOSYSTEM` ranges.
/// Package names are kept as published; PEP 503 normalization is the domain
/// matcher's job.
pub(super) fn to_affected_packages(osv_vuln: &OsvVulnerability) -> Vec<AffectedPackage> {
    osv_vuln
        .affected
        .iter()
        .flatten()
        .filter_map(to_affected_package)
        .collect()
}

/// Maps one `affected` entry, or `None` when it has no `package` (CVE-sourced
/// records) or belongs to an ecosystem other than PyPI.
fn to_affected_package(affected: &OsvAffected) -> Option<AffectedPackage> {
    let package = affected.package.as_ref()?;
    if package.ecosystem != ECOSYSTEM_PYPI {
        return None;
    }
    let ranges = affected
        .ranges
        .iter()
        .flatten()
        .filter(|r| r.range_type == RANGE_TYPE_ECOSYSTEM)
        .flat_map(|r| fold_events(&r.events))
        .collect();

    Some(AffectedPackage {
        name: package.name.clone(),
        ranges,
        versions: affected.versions.clone(),
    })
}

/// Folds one OSV range's events into flattened intervals, in event order.
///
/// An `introduced` opens an interval; the next `fixed` or `last_affected`
/// closes it. An interval still open at the end is emitted with no upper
/// bound. A closer with nothing open is emitted with `introduced: None`
/// ("from the beginning"). A second `introduced` while one is open emits
/// the first as unbounded — over-reporting is the safe direction here.
/// Other event kinds (e.g. `limit`) are ignored.
fn fold_events(events: &[OsvEvent]) -> Vec<AffectedRange> {
    let unbounded = |introduced| AffectedRange {
        introduced,
        fixed: None,
        last_affected: None,
    };
    let mut ranges = Vec::new();
    let mut open: Option<Option<String>> = None;

    for event in events {
        if let Some(introduced) = &event.introduced {
            if let Some(prev) = open.replace(Some(introduced.clone())) {
                ranges.push(unbounded(prev));
            }
        } else if event.fixed.is_some() || event.last_affected.is_some() {
            ranges.push(AffectedRange {
                introduced: open.take().flatten(),
                fixed: event.fixed.clone(),
                last_affected: event.last_affected.clone(),
            });
        }
    }
    if let Some(prev) = open {
        ranges.push(unbounded(prev));
    }
    ranges
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range(introduced: Option<&str>, fixed: Option<&str>, last: Option<&str>) -> AffectedRange {
        AffectedRange {
            introduced: introduced.map(String::from),
            fixed: fixed.map(String::from),
            last_affected: last.map(String::from),
        }
    }

    fn affected(osv_json: serde_json::Value) -> Vec<AffectedPackage> {
        to_affected_packages(&serde_json::from_value(osv_json).unwrap())
    }

    #[test]
    fn test_to_affected_packages_multi_range_and_last_affected() {
        let affected = affected(serde_json::json!({
            "id": "PYSEC-multi",
            "affected": [{
                "package": { "name": "Django", "ecosystem": "PyPI" },
                "ranges": [{
                    "type": "ECOSYSTEM",
                    "events": [
                        { "introduced": "0" }, { "fixed": "3.2.20" },
                        { "introduced": "4.0" }, { "fixed": "4.1.10" },
                        { "introduced": "4.2" }, { "last_affected": "4.2.2" }
                    ]
                }]
            }]
        }));
        assert_eq!(affected[0].name, "Django");
        assert_eq!(
            affected[0].ranges,
            vec![
                range(Some("0"), Some("3.2.20"), None),
                range(Some("4.0"), Some("4.1.10"), None),
                range(Some("4.2"), None, Some("4.2.2")),
            ]
        );
    }

    #[test]
    fn test_to_affected_packages_no_fixed_event_is_unbounded() {
        let affected = affected(serde_json::json!({
            "id": "GHSA-nofix",
            "affected": [{
                "package": { "name": "abandoned-pkg", "ecosystem": "PyPI" },
                "ranges": [{ "type": "ECOSYSTEM", "events": [ { "introduced": "1.0" } ] }]
            }]
        }));
        assert_eq!(affected[0].ranges, vec![range(Some("1.0"), None, None)]);
    }

    #[test]
    fn test_to_affected_packages_filters_non_pypi_and_non_ecosystem() {
        let affected = affected(serde_json::json!({
            "id": "GHSA-mixed",
            "affected": [
                {
                    "package": { "name": "lodash", "ecosystem": "npm" },
                    "ranges": [{ "type": "SEMVER", "events": [ { "introduced": "0" }, { "fixed": "4.17.21" } ] }]
                },
                {
                    "package": { "name": "pillow", "ecosystem": "PyPI" },
                    "ranges": [
                        { "type": "GIT", "repo": "https://example.invalid", "events": [ { "introduced": "0" }, { "fixed": "abc123" } ] },
                        { "type": "ECOSYSTEM", "events": [ { "introduced": "0" }, { "fixed": "10.0.1" } ] }
                    ]
                }
            ]
        }));
        assert_eq!(affected.len(), 1);
        assert_eq!(affected[0].name, "pillow");
        assert_eq!(
            affected[0].ranges,
            vec![range(Some("0"), Some("10.0.1"), None)]
        );
    }

    #[test]
    fn test_fold_events_edge_cases() {
        let events: Vec<OsvEvent> = serde_json::from_value(serde_json::json!([
            { "fixed": "1.0" },
            { "introduced": "2.0" },
            { "introduced": "3.0" },
            { "limit": "9.9" },
            { "fixed": "3.5" }
        ]))
        .unwrap();
        assert_eq!(
            fold_events(&events),
            vec![
                // A closer with nothing open means "from the beginning".
                range(None, Some("1.0"), None),
                // A second `introduced` emits the first one unbounded.
                range(Some("2.0"), None, None),
                range(Some("3.0"), Some("3.5"), None),
            ]
        );
    }
}
