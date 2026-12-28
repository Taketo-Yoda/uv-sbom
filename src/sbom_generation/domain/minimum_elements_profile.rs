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

/// Machine-readable identifier for a required SBOM field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RequiredFieldId {
    SupplierName,
    ComponentName,
    ComponentVersion,
    UniqueIdentifier,
    DependencyRelationship,
    AuthorName,
    Timestamp,
    ComponentHash,
    License,
}

/// A single SBOM field that a minimum-elements profile requires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequiredField {
    /// Machine-readable identifier for this field.
    pub id: RequiredFieldId,
    /// Human-readable label for error/report output.
    pub label: &'static str,
}

impl std::str::FromStr for MinimumElementsProfile {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "cisa2026" => Ok(Self::Cisa2026),
            "bsi" => Ok(Self::Bsi),
            "cra" => Ok(Self::Cra),
            _ => Err(()),
        }
    }
}

impl MinimumElementsProfile {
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
        id: RequiredFieldId::SupplierName,
        label: "Supplier Name",
    },
    RequiredField {
        id: RequiredFieldId::ComponentName,
        label: "Component Name",
    },
    RequiredField {
        id: RequiredFieldId::ComponentVersion,
        label: "Component Version",
    },
    RequiredField {
        id: RequiredFieldId::UniqueIdentifier,
        label: "Unique Identifier",
    },
    RequiredField {
        id: RequiredFieldId::DependencyRelationship,
        label: "Dependency Relationship",
    },
    RequiredField {
        id: RequiredFieldId::AuthorName,
        label: "Author of SBOM Data",
    },
    RequiredField {
        id: RequiredFieldId::Timestamp,
        label: "Timestamp",
    },
];

static BSI_FIELDS: [RequiredField; 9] = [
    RequiredField {
        id: RequiredFieldId::SupplierName,
        label: "Supplier Name",
    },
    RequiredField {
        id: RequiredFieldId::ComponentName,
        label: "Component Name",
    },
    RequiredField {
        id: RequiredFieldId::ComponentVersion,
        label: "Component Version",
    },
    RequiredField {
        id: RequiredFieldId::UniqueIdentifier,
        label: "Unique Identifier",
    },
    RequiredField {
        id: RequiredFieldId::DependencyRelationship,
        label: "Dependency Relationship",
    },
    RequiredField {
        id: RequiredFieldId::AuthorName,
        label: "Author of SBOM Data",
    },
    RequiredField {
        id: RequiredFieldId::Timestamp,
        label: "Timestamp",
    },
    RequiredField {
        id: RequiredFieldId::ComponentHash,
        label: "Component Hash",
    },
    RequiredField {
        id: RequiredFieldId::License,
        label: "License Information",
    },
];

static CRA_FIELDS: [RequiredField; 8] = [
    RequiredField {
        id: RequiredFieldId::SupplierName,
        label: "Supplier Name",
    },
    RequiredField {
        id: RequiredFieldId::ComponentName,
        label: "Component Name",
    },
    RequiredField {
        id: RequiredFieldId::ComponentVersion,
        label: "Component Version",
    },
    RequiredField {
        id: RequiredFieldId::UniqueIdentifier,
        label: "Unique Identifier",
    },
    RequiredField {
        id: RequiredFieldId::DependencyRelationship,
        label: "Dependency Relationship",
    },
    RequiredField {
        id: RequiredFieldId::AuthorName,
        label: "Author of SBOM Data",
    },
    RequiredField {
        id: RequiredFieldId::Timestamp,
        label: "Timestamp",
    },
    RequiredField {
        id: RequiredFieldId::ComponentHash,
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
            "cisa2026".parse::<MinimumElementsProfile>(),
            Ok(MinimumElementsProfile::Cisa2026)
        );
        assert_eq!(
            "bsi".parse::<MinimumElementsProfile>(),
            Ok(MinimumElementsProfile::Bsi)
        );
        assert_eq!(
            "cra".parse::<MinimumElementsProfile>(),
            Ok(MinimumElementsProfile::Cra)
        );
    }

    #[test]
    fn test_from_str_case_insensitive() {
        assert_eq!(
            "CISA2026".parse::<MinimumElementsProfile>(),
            Ok(MinimumElementsProfile::Cisa2026)
        );
        assert_eq!(
            "Bsi".parse::<MinimumElementsProfile>(),
            Ok(MinimumElementsProfile::Bsi)
        );
        assert_eq!(
            "CRA".parse::<MinimumElementsProfile>(),
            Ok(MinimumElementsProfile::Cra)
        );
    }

    #[test]
    fn test_from_str_invalid() {
        assert!("unknown".parse::<MinimumElementsProfile>().is_err());
        assert!("".parse::<MinimumElementsProfile>().is_err());
        assert!("nist".parse::<MinimumElementsProfile>().is_err());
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
            RequiredFieldId::SupplierName,
            RequiredFieldId::ComponentName,
            RequiredFieldId::ComponentVersion,
            RequiredFieldId::UniqueIdentifier,
            RequiredFieldId::DependencyRelationship,
            RequiredFieldId::AuthorName,
            RequiredFieldId::Timestamp,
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
                    "{profile:?} missing base field '{base_id:?}'"
                );
            }
        }
    }
}
