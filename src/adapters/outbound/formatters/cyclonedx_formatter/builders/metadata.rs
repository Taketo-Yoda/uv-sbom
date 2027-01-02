use crate::application::read_models::{component_bom_ref, SbomMetadataView};

use super::super::schema::{Metadata, MetadataComponent, Property, Tool};

/// Build a CycloneDX `Metadata` from an [`SbomMetadataView`].
pub(in super::super) fn build(metadata: &SbomMetadataView) -> Metadata {
    let component = metadata.component.as_ref().map(|c| MetadataComponent {
        component_type: "application".to_string(),
        bom_ref: component_bom_ref(&c.name, &c.version),
        name: c.name.clone(),
        version: c.version.clone(),
    });

    let properties = build_generation_context_properties(metadata);

    Metadata {
        timestamp: metadata.timestamp.clone(),
        tools: vec![Tool {
            name: metadata.tool_name.clone(),
            version: metadata.tool_version.clone(),
        }],
        component,
        properties,
    }
}

fn build_generation_context_properties(metadata: &SbomMetadataView) -> Option<Vec<Property>> {
    let ctx = &metadata.generation_context;
    let mut props = Vec::new();

    if let Some(ref commit) = ctx.git_commit {
        props.push(Property {
            name: "uv-sbom:git-commit".to_string(),
            value: commit.clone(),
        });
    }
    if let Some(ref sha) = ctx.lockfile_sha256 {
        props.push(Property {
            name: "uv-sbom:lockfile-sha256".to_string(),
            value: sha.clone(),
        });
    }
    if let Some(ref ver) = ctx.uv_version {
        props.push(Property {
            name: "uv-sbom:uv-version".to_string(),
            value: ver.clone(),
        });
    }

    if props.is_empty() {
        None
    } else {
        Some(props)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::read_models::GenerationContext;

    fn metadata_view(ctx: GenerationContext) -> SbomMetadataView {
        SbomMetadataView {
            timestamp: "2024-01-01T00:00:00Z".to_string(),
            tool_name: "uv-sbom".to_string(),
            tool_version: "1.0.0".to_string(),
            serial_number: "urn:uuid:test-123".to_string(),
            component: None,
            generation_context: ctx,
        }
    }

    #[test]
    fn test_no_properties_when_context_is_default() {
        let m = build(&metadata_view(GenerationContext::default()));
        assert!(m.properties.is_none());
    }

    #[test]
    fn test_all_properties_emitted() {
        let ctx = GenerationContext {
            git_commit: Some("abc123".to_string()),
            lockfile_sha256: Some("deadbeef".to_string()),
            uv_version: Some("0.6.14".to_string()),
        };
        let m = build(&metadata_view(ctx));
        let props = m.properties.unwrap();
        assert_eq!(props.len(), 3);
        assert_eq!(props[0].name, "uv-sbom:git-commit");
        assert_eq!(props[0].value, "abc123");
        assert_eq!(props[1].name, "uv-sbom:lockfile-sha256");
        assert_eq!(props[1].value, "deadbeef");
        assert_eq!(props[2].name, "uv-sbom:uv-version");
        assert_eq!(props[2].value, "0.6.14");
    }

    #[test]
    fn test_partial_context_emits_only_present_fields() {
        let ctx = GenerationContext {
            git_commit: None,
            lockfile_sha256: Some("sha256hash".to_string()),
            uv_version: None,
        };
        let m = build(&metadata_view(ctx));
        let props = m.properties.unwrap();
        assert_eq!(props.len(), 1);
        assert_eq!(props[0].name, "uv-sbom:lockfile-sha256");
    }
}
