//! Minimum-elements validation report read model
//!
//! Provides a per-field compliance status for a given regulatory profile,
//! produced by validating the already-built `SbomReadModel`.

use crate::sbom_generation::domain::minimum_elements_profile::{
    MinimumElementsProfile, RequiredFieldId,
};

/// Status of a single required field in the minimum-elements check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldStatus {
    /// The field is fully populated across all relevant items.
    Present,
    /// The field is populated for some but not all items.
    Partial,
    /// The field is entirely absent or empty.
    Missing,
}

/// One entry in the minimum-elements validation report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MinimumElementsFieldEntry {
    /// Machine-readable identifier (matches `RequiredField.id`).
    pub field_id: RequiredFieldId,
    /// Human-readable label (matches `RequiredField.label`).
    pub label: &'static str,
    /// Whether the field is present, partial, or missing.
    pub status: FieldStatus,
}

/// Report of minimum-elements validation against a regulatory profile.
#[derive(Debug, Clone)]
pub struct MinimumElementsReport {
    /// The profile that was validated against.
    pub profile: MinimumElementsProfile,
    /// Per-field validation entries, in the same order as `profile.required_fields()`.
    pub entries: Vec<MinimumElementsFieldEntry>,
}

impl MinimumElementsReport {
    /// Returns `true` when every required field is fully present.
    pub fn all_present(&self) -> bool {
        self.entries
            .iter()
            .all(|e| e.status == FieldStatus::Present)
    }

    /// Returns the number of fields with `Missing` status.
    pub fn missing_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.status == FieldStatus::Missing)
            .count()
    }

    /// Returns the number of fields with `Partial` status.
    pub fn partial_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.status == FieldStatus::Partial)
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_entry(
        field_id: RequiredFieldId,
        label: &'static str,
        status: FieldStatus,
    ) -> MinimumElementsFieldEntry {
        MinimumElementsFieldEntry {
            field_id,
            label,
            status,
        }
    }

    #[test]
    fn test_all_present_when_all_fields_present() {
        let report = MinimumElementsReport {
            profile: MinimumElementsProfile::Cisa2026,
            entries: vec![
                make_entry(
                    RequiredFieldId::ComponentName,
                    "Component Name",
                    FieldStatus::Present,
                ),
                make_entry(
                    RequiredFieldId::Timestamp,
                    "Timestamp",
                    FieldStatus::Present,
                ),
            ],
        };
        assert!(report.all_present());
    }

    #[test]
    fn test_all_present_false_when_missing() {
        let report = MinimumElementsReport {
            profile: MinimumElementsProfile::Cisa2026,
            entries: vec![
                make_entry(
                    RequiredFieldId::ComponentName,
                    "Component Name",
                    FieldStatus::Present,
                ),
                make_entry(
                    RequiredFieldId::ComponentHash,
                    "Component Hash",
                    FieldStatus::Missing,
                ),
            ],
        };
        assert!(!report.all_present());
    }

    #[test]
    fn test_all_present_false_when_partial() {
        let report = MinimumElementsReport {
            profile: MinimumElementsProfile::Bsi,
            entries: vec![make_entry(
                RequiredFieldId::ComponentHash,
                "Component Hash",
                FieldStatus::Partial,
            )],
        };
        assert!(!report.all_present());
    }

    #[test]
    fn test_missing_count() {
        let report = MinimumElementsReport {
            profile: MinimumElementsProfile::Cra,
            entries: vec![
                make_entry(
                    RequiredFieldId::ComponentName,
                    "Component Name",
                    FieldStatus::Present,
                ),
                make_entry(
                    RequiredFieldId::ComponentHash,
                    "Component Hash",
                    FieldStatus::Missing,
                ),
                make_entry(
                    RequiredFieldId::License,
                    "License Information",
                    FieldStatus::Missing,
                ),
            ],
        };
        assert_eq!(report.missing_count(), 2);
    }

    #[test]
    fn test_partial_count() {
        let report = MinimumElementsReport {
            profile: MinimumElementsProfile::Bsi,
            entries: vec![
                make_entry(
                    RequiredFieldId::ComponentHash,
                    "Component Hash",
                    FieldStatus::Partial,
                ),
                make_entry(
                    RequiredFieldId::License,
                    "License Information",
                    FieldStatus::Partial,
                ),
                make_entry(
                    RequiredFieldId::Timestamp,
                    "Timestamp",
                    FieldStatus::Present,
                ),
            ],
        };
        assert_eq!(report.partial_count(), 2);
    }

    #[test]
    fn test_empty_report() {
        let report = MinimumElementsReport {
            profile: MinimumElementsProfile::Cisa2026,
            entries: vec![],
        };
        assert!(report.all_present());
        assert_eq!(report.missing_count(), 0);
        assert_eq!(report.partial_count(), 0);
    }
}
