//! Component view structs for read model
//!
//! These structs provide a flattened, query-optimized view of component data.

/// Returns the BOM reference (`bom-ref`) uv-sbom gives a component:
/// `{name}-{version}`.
///
/// Shared by the SBOM's components, its `metadata.component`, and the VEX
/// document's `metadata.component` (#1412), so a VEX document refers to the
/// same project component as the SBOM generated for that project.
pub fn component_bom_ref(name: &str, version: &str) -> String {
    format!("{name}-{version}")
}

/// View representation of a software component
#[derive(Debug, Clone)]
pub struct ComponentView {
    /// BOM reference identifier
    pub bom_ref: String,
    /// Component name
    pub name: String,
    /// Component version
    pub version: String,
    /// Package URL (purl)
    pub purl: String,
    /// License information
    pub license: Option<LicenseView>,
    /// Component description
    pub description: Option<String>,
    /// SHA256 hash of the component
    pub sha256_hash: Option<String>,
    /// Whether this is a direct dependency
    pub is_direct_dependency: bool,
}

/// View representation of license information
#[derive(Debug, Clone)]
pub struct LicenseView {
    /// SPDX license identifier
    pub spdx_id: Option<String>,
    /// License name
    pub name: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_component_bom_ref_joins_name_and_version() {
        assert_eq!(component_bom_ref("my-app", "1.2.0"), "my-app-1.2.0");
    }
}
