//! VEX (Vulnerability Exploitability eXchange) read models (#1410, parent #1247).
//!
//! These structs provide a query-optimized view of vulnerability suppression
//! data for VEX document generation. The read models are format-neutral: the
//! CycloneDX VEX JSON formatter (#1411) maps them to wire tokens.

use crate::sbom_generation::domain::services::vex_justification_mapper::{
    VexAnalysisState, VexJustification,
};

/// Where a VEX statement originated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VexStatementSource {
    /// From an `ignore_cves` entry in the config file.
    IgnoreCves,
    /// From a `--baseline` suppression file.
    Baseline,
}

/// A single VEX statement: one vulnerability assessment for one package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VexStatement {
    /// The vulnerability identifier (e.g. "CVE-2024-1234").
    pub vulnerability_id: String,
    /// The affected package name, if known (baseline entries carry it).
    pub affected_package: Option<String>,
    /// The affected package version, if known (baseline entries carry it).
    pub affected_version: Option<String>,
    /// The analysis state derived from the suppression reason.
    pub state: VexAnalysisState,
    /// The justification category, when the state is `NotAffected` and a
    /// keyword matched.
    pub justification: Option<VexJustification>,
    /// The original suppression reason text, when non-empty.
    pub detail: Option<String>,
    /// Where this statement came from.
    pub source: VexStatementSource,
}

/// A complete VEX document ready for formatting.
#[derive(Debug, Clone)]
pub struct VexDocument {
    /// Tool name that produced the VEX (always "uv-sbom").
    pub tool_name: String,
    /// Tool version.
    pub tool_version: String,
    /// ISO 8601 timestamp of generation.
    pub timestamp: String,
    /// Name of the project this VEX describes, used as `metadata.component.name`
    /// in CycloneDX output. Populated by the CLI layer from the lockfile's
    /// project name or the working directory name.
    pub project_name: Option<String>,
    /// Reference to the SBOM this VEX applies to, if available.
    pub bom_ref: Option<String>,
    /// The VEX statements.
    pub statements: Vec<VexStatement>,
}

impl VexDocument {
    /// Returns `true` when the document contains no statements.
    pub fn is_empty(&self) -> bool {
        self.statements.is_empty()
    }

    /// Returns the total number of statements.
    pub fn statement_count(&self) -> usize {
        self.statements.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_statement(id: &str, source: VexStatementSource) -> VexStatement {
        VexStatement {
            vulnerability_id: id.to_string(),
            affected_package: None,
            affected_version: None,
            state: VexAnalysisState::NotAffected,
            justification: None,
            detail: None,
            source,
        }
    }

    fn make_document(statements: Vec<VexStatement>) -> VexDocument {
        VexDocument {
            tool_name: "uv-sbom".to_string(),
            tool_version: "0.1.0".to_string(),
            timestamp: "2026-12-28T00:00:00Z".to_string(),
            project_name: None,
            bom_ref: None,
            statements,
        }
    }

    #[test]
    fn test_empty_document() {
        let doc = make_document(vec![]);
        assert!(doc.is_empty());
        assert_eq!(doc.statement_count(), 0);
    }

    #[test]
    fn test_non_empty_document() {
        let doc = make_document(vec![
            make_statement("CVE-2024-001", VexStatementSource::IgnoreCves),
            make_statement("CVE-2024-002", VexStatementSource::Baseline),
        ]);
        assert!(!doc.is_empty());
        assert_eq!(doc.statement_count(), 2);
    }

    #[test]
    fn test_statement_source_equality() {
        assert_eq!(
            VexStatementSource::IgnoreCves,
            VexStatementSource::IgnoreCves
        );
        assert_eq!(VexStatementSource::Baseline, VexStatementSource::Baseline);
        assert_ne!(VexStatementSource::IgnoreCves, VexStatementSource::Baseline);
    }

    #[test]
    fn test_statement_with_all_fields() {
        let stmt = VexStatement {
            vulnerability_id: "CVE-2024-1234".to_string(),
            affected_package: Some("requests".to_string()),
            affected_version: Some("2.31.0".to_string()),
            state: VexAnalysisState::NotAffected,
            justification: Some(VexJustification::CodeNotReachable),
            detail: Some("not reachable from our API".to_string()),
            source: VexStatementSource::IgnoreCves,
        };
        assert_eq!(stmt.vulnerability_id, "CVE-2024-1234");
        assert_eq!(stmt.affected_package.as_deref(), Some("requests"));
        assert_eq!(stmt.affected_version.as_deref(), Some("2.31.0"));
        assert_eq!(stmt.justification, Some(VexJustification::CodeNotReachable));
    }

    #[test]
    fn test_document_with_bom_ref() {
        let doc = VexDocument {
            tool_name: "uv-sbom".to_string(),
            tool_version: "0.1.0".to_string(),
            timestamp: "2026-12-28T00:00:00Z".to_string(),
            project_name: Some("my-project".to_string()),
            bom_ref: Some("urn:uuid:12345".to_string()),
            statements: vec![],
        };
        assert_eq!(doc.bom_ref.as_deref(), Some("urn:uuid:12345"));
    }
}
