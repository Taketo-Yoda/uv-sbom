/// Minimum-elements compliance profiles for SBOM validation.
///
/// Each variant defines a set of SBOM fields that the corresponding
/// regulatory or industry framework considers mandatory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MinimumElementsProfile {
    /// U.S. CISA 2026 Secure Software Development minimum-elements guidance.
    Cisa2026,
    /// German BSI TR-03183-2 minimum SBOM requirements.
    Bsi,
    /// EU Cyber Resilience Act SBOM requirements.
    Cra,
}

/// A single SBOM field that a minimum-elements profile requires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequiredField {
    /// Machine-readable identifier (e.g. "supplier_name", "component_version").
    pub id: &'static str,
    /// Human-readable label for error/report output.
    pub label: &'static str,
}

impl MinimumElementsProfile {
    /// Parse a profile name from CLI/config string input (case-insensitive).
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "cisa2026" => Some(Self::Cisa2026),
            "bsi" => Some(Self::Bsi),
            "cra" => Some(Self::Cra),
            _ => None,
        }
    }

    /// Returns the set of required field descriptors for this profile.
    ///
    /// Each descriptor names one SBOM element the profile considers mandatory.
    /// The actual validation logic (checking these against an SBOM) is a
    /// separate subtask.
    pub fn required_fields(&self) -> &'static [RequiredField] {
        match self {
            Self::Cisa2026 => &CISA_2026_FIELDS,
            Self::Bsi => &BSI_FIELDS,
            Self::Cra => &CRA_FIELDS,
        }
    }
}

static CISA_2026_FIELDS: [RequiredField; 7] = [
    RequiredField {
        id: "supplier_name",
        label: "Supplier Name",
    },
    RequiredField {
        id: "component_name",
        label: "Component Name",
    },
    RequiredField {
        id: "component_version",
        label: "Component Version",
    },
    RequiredField {
        id: "unique_identifier",
        label: "Unique Identifier",
    },
    RequiredField {
        id: "dependency_relationship",
        label: "Dependency Relationship",
    },
    RequiredField {
        id: "author_name",
        label: "Author of SBOM Data",
    },
    RequiredField {
        id: "timestamp",
        label: "Timestamp",
    },
];

static BSI_FIELDS: [RequiredField; 9] = [
    RequiredField {
        id: "supplier_name",
        label: "Supplier Name",
    },
    RequiredField {
        id: "component_name",
        label: "Component Name",
    },
    RequiredField {
        id: "component_version",
        label: "Component Version",
    },
    RequiredField {
        id: "unique_identifier",
        label: "Unique Identifier",
    },
    RequiredField {
        id: "dependency_relationship",
        label: "Dependency Relationship",
    },
    RequiredField {
        id: "author_name",
        label: "Author of SBOM Data",
    },
    RequiredField {
        id: "timestamp",
        label: "Timestamp",
    },
    RequiredField {
        id: "component_hash",
        label: "Component Hash",
    },
    RequiredField {
        id: "license",
        label: "License Information",
    },
];

static CRA_FIELDS: [RequiredField; 8] = [
    RequiredField {
        id: "supplier_name",
        label: "Supplier Name",
    },
    RequiredField {
        id: "component_name",
        label: "Component Name",
    },
    RequiredField {
        id: "component_version",
        label: "Component Version",
    },
    RequiredField {
        id: "unique_identifier",
        label: "Unique Identifier",
    },
    RequiredField {
        id: "dependency_relationship",
        label: "Dependency Relationship",
    },
    RequiredField {
        id: "author_name",
        label: "Author of SBOM Data",
    },
    RequiredField {
        id: "timestamp",
        label: "Timestamp",
    },
    RequiredField {
        id: "component_hash",
        label: "Component Hash",
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn test_from_str_valid_profiles() {
        assert_eq!(
            MinimumElementsProfile::from_str("cisa2026"),
            Some(MinimumElementsProfile::Cisa2026)
        );
        assert_eq!(
            MinimumElementsProfile::from_str("bsi"),
            Some(MinimumElementsProfile::Bsi)
        );
        assert_eq!(
            MinimumElementsProfile::from_str("cra"),
            Some(MinimumElementsProfile::Cra)
        );
    }

    #[test]
    fn test_from_str_case_insensitive() {
        assert_eq!(
            MinimumElementsProfile::from_str("CISA2026"),
            Some(MinimumElementsProfile::Cisa2026)
        );
        assert_eq!(
            MinimumElementsProfile::from_str("Bsi"),
            Some(MinimumElementsProfile::Bsi)
        );
        assert_eq!(
            MinimumElementsProfile::from_str("CRA"),
            Some(MinimumElementsProfile::Cra)
        );
    }

    #[test]
    fn test_from_str_invalid() {
        assert_eq!(MinimumElementsProfile::from_str("unknown"), None);
        assert_eq!(MinimumElementsProfile::from_str(""), None);
        assert_eq!(MinimumElementsProfile::from_str("nist"), None);
    }

    #[test]
    fn test_each_profile_has_nonempty_required_fields() {
        for profile in [
            MinimumElementsProfile::Cisa2026,
            MinimumElementsProfile::Bsi,
            MinimumElementsProfile::Cra,
        ] {
            let fields = profile.required_fields();
            assert!(!fields.is_empty(), "{profile:?} has no required fields");
        }
    }

    #[test]
    fn test_each_profile_has_unique_field_ids() {
        for profile in [
            MinimumElementsProfile::Cisa2026,
            MinimumElementsProfile::Bsi,
            MinimumElementsProfile::Cra,
        ] {
            let fields = profile.required_fields();
            let ids: HashSet<_> = fields.iter().map(|f| f.id).collect();
            assert_eq!(
                ids.len(),
                fields.len(),
                "{profile:?} has duplicate field ids"
            );
        }
    }

    #[test]
    fn test_cisa2026_has_seven_fields() {
        assert_eq!(MinimumElementsProfile::Cisa2026.required_fields().len(), 7);
    }

    #[test]
    fn test_bsi_has_nine_fields() {
        assert_eq!(MinimumElementsProfile::Bsi.required_fields().len(), 9);
    }

    #[test]
    fn test_cra_has_eight_fields() {
        assert_eq!(MinimumElementsProfile::Cra.required_fields().len(), 8);
    }

    #[test]
    fn test_all_profiles_share_base_fields() {
        let base_ids = [
            "supplier_name",
            "component_name",
            "component_version",
            "unique_identifier",
            "dependency_relationship",
            "author_name",
            "timestamp",
        ];
        for profile in [
            MinimumElementsProfile::Cisa2026,
            MinimumElementsProfile::Bsi,
            MinimumElementsProfile::Cra,
        ] {
            let ids: HashSet<_> = profile.required_fields().iter().map(|f| f.id).collect();
            for base_id in &base_ids {
                assert!(
                    ids.contains(base_id),
                    "{profile:?} missing base field '{base_id}'"
                );
            }
        }
    }
}
