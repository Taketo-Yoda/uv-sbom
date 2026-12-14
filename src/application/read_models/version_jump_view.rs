//! View of a version jump magnitude (#1191, #1268).
//!
//! Mirrors the domain [`VersionJumpMagnitude`], which stays serde-free. Serializes as
//! a snake_case string (`"major"`, `"minor"`, `"patch"`).

use crate::sbom_generation::domain::services::version_jump_classifier::VersionJumpMagnitude;
use serde::Serialize;

/// Magnitude of the change between a current and a fixed/target version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionJumpView {
    Major,
    Minor,
    Patch,
}

impl From<VersionJumpMagnitude> for VersionJumpView {
    fn from(magnitude: VersionJumpMagnitude) -> Self {
        match magnitude {
            VersionJumpMagnitude::Major => Self::Major,
            VersionJumpMagnitude::Minor => Self::Minor,
            VersionJumpMagnitude::Patch => Self::Patch,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_from_magnitude() {
        assert_eq!(
            VersionJumpView::from(VersionJumpMagnitude::Major),
            VersionJumpView::Major
        );
        assert_eq!(
            VersionJumpView::from(VersionJumpMagnitude::Minor),
            VersionJumpView::Minor
        );
        assert_eq!(
            VersionJumpView::from(VersionJumpMagnitude::Patch),
            VersionJumpView::Patch
        );
    }

    #[test]
    fn test_serializes_as_snake_case_string() {
        assert_eq!(
            serde_json::to_string(&VersionJumpView::Major).unwrap(),
            "\"major\""
        );
        assert_eq!(
            serde_json::to_string(&VersionJumpView::Minor).unwrap(),
            "\"minor\""
        );
        assert_eq!(
            serde_json::to_string(&VersionJumpView::Patch).unwrap(),
            "\"patch\""
        );
    }
}
